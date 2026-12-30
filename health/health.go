package health

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
)

// Controller is the model one rule run sees: one controller's snapshot and
// the fleet index for cross-controller checks.
type Controller struct {
	fleet    map[string]participant
	hardware map[string]assess.SubjectPart
	observed observations
	links    func() []wireless.ClientView
	nearby   func() *roam.Neighbourhood
	Snapshot *wireless.Snapshot
	Index    *wireless.Index
	// Quality and Roaming are the models the RF rules apply.
	Quality quality.Profile
	Roaming roam.Params
	// Tracks are the analyzed sighting histories of the fleet, or nil.
	Tracks []roam.Track
}

// Direct users of Catalog can also construct the model without Inspector.
func (c Controller) clients() []wireless.ClientView {
	if c.links == nil {
		return c.Index.ClientLinks(c.Snapshot)
	}
	return c.links()
}

func (c Controller) neighbours() *roam.Neighbourhood {
	if c.nearby == nil {
		return c.Roaming.Neighbourhood(c.Snapshot)
	}
	return c.nearby()
}

func (c Controller) subject() assess.Subject {
	return assess.NewSubject("controller", c.Snapshot.Controller.Label())
}

func (c Controller) ap(name string) assess.Subject { return c.subject().Child("ap", name) }

func (c Controller) client(m wireless.MAC) assess.Subject {
	return c.subject().Child("client", m.H3C())
}

// Inspector runs the fleet health catalog.
type Inspector struct {
	policies map[assess.RuleID]string
	params   map[assess.RuleID]map[string]float64
	engine   *assess.Engine[Controller]
	quality  quality.Profile
	roaming  roam.Params
}

// Options are the models the inspector's RF rules use.
type Options struct {
	Quality quality.Profile
	Roaming roam.Params
}

// New returns an inspector under policy. verify resolves the commands that
// re-check a finding and may be nil.
func New(policy assess.Policy, verify assess.VerifyCommands, o Options) (*Inspector, error) {
	if err := errors.Join(o.Quality.Validate(), o.Roaming.Validate()); err != nil {
		return nil, fmt.Errorf("health: %w", err)
	}
	catalog, err := Catalog()
	if err != nil {
		return nil, err
	}
	engine, err := assess.NewEngine(catalog, policy, assess.Options{Verify: verify})
	if err != nil {
		return nil, fmt.Errorf("health: %w", err)
	}
	params, err := freezeParams(catalog, policy)
	if err != nil {
		return nil, err
	}
	policies, err := policyIdentities(catalog, policy, o)
	if err != nil {
		return nil, err
	}
	return &Inspector{engine: engine, policies: policies, params: params, quality: o.Quality.Clone(), roaming: o.Roaming}, nil
}

// Catalog returns the rule catalog.
func Catalog() (*assess.Catalog[Controller], error) {
	c, err := assess.NewCatalog(append(rules(), rfRules()...)...)
	if err != nil {
		return nil, fmt.Errorf("health: %w", err)
	}
	return c, nil
}

// Report is the assessment of every controller.
type Report struct {
	CollectionID string             `json:"collection_id,omitempty"`
	Controllers  []ControllerReport `json:"controllers"`
}

// ControllerReport is one controller's assessment.
type ControllerReport struct {
	hardware   map[string]assess.SubjectPart
	observed   observations
	Controller wireless.Controller `json:"controller"`
	Assessment assess.Assessment   `json:"assessment"`
}

// ResultStatus preserves missing or skipped rule evidence in a successful command document.
func (r Report) ResultStatus() string {
	if len(r.Controllers) == 0 {
		return "unknown"
	}
	status := "ok"
	for _, c := range r.Controllers {
		if c.Assessment.Incomplete() || slices.ContainsFunc(c.Assessment.Rules, func(r assess.RuleOutcome) bool { return len(r.Missing) > 0 }) {
			return "partial"
		}
		if len(c.Assessment.Findings) > 0 {
			status = "findings"
		}
	}
	return status
}

// Findings returns every finding across controllers, most severe first.
func (r Report) Findings() []assess.Finding {
	var out []assess.Finding
	for _, c := range r.Controllers {
		out = append(out, c.Assessment.Findings...)
	}
	slices.SortStableFunc(out, func(a, b assess.Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	return out
}

// Run assesses each indexed controller. Each controller's evidence gates
// its own rules, so one partial controller does not silence the others.
// tracks is the analyzed sighting history; nil skips the roaming rules.
func (in *Inspector) Run(ctx context.Context, ix *wireless.Index, tracks []roam.Track) (Report, error) {
	return in.run(ctx, ix, tracks, false, nil)
}

// RunCollected assesses one immutable controller sweep. It retains the subjects
// that the rules actually evaluated and does not merge unrelated roaming history.
func (in *Inspector) RunCollected(ctx context.Context, ix *wireless.Index) (Report, error) {
	return in.run(ctx, ix, nil, true, nil)
}

func (in *Inspector) run(ctx context.Context, ix *wireless.Index, tracks []roam.Track, collect bool, witnesses map[string]ClientWitness) (Report, error) {
	var r Report
	snapshots := ix.Snapshots()
	fleet, fleetStatus := fleetClients(snapshots, witnesses)
	if collect && fleetStatus.Complete() {
		ix = ix.ServiceView(witnessedTunnels(snapshots, witnesses))
	}
	for _, s := range snapshots {
		cov := s.Coverage().With(DimensionFleetClients, fleetStatus).With(DimensionRoaming, evidence.StatusNotRequested)
		// A complete table with a repeated key cannot identify which
		// object passed or failed. Keep unrelated dimensions usable.
		if !fleetStatus.Complete() && s.Clients.Status.Complete() && (s.Station != nil || s.AmbiguousIdentity(wireless.DimensionClients)) {
			cov = cov.With(wireless.DimensionClients, evidence.StatusPartial)
		}
		if s.AccessPoints.Status.Complete() && s.AmbiguousIdentity(wireless.DimensionAccessPoints) {
			cov = cov.With(wireless.DimensionAccessPoints, evidence.StatusPartial)
		}
		if slices.ContainsFunc(tracks, func(t roam.Track) bool { return t.Host == s.Controller.Host && t.Sightings >= 2 && !t.Insufficient }) {
			cov = cov.With(DimensionRoaming, evidence.StatusComplete)
		}
		model := Controller{fleet: fleet, Snapshot: s, Index: ix, Quality: in.quality, Roaming: in.roaming, Tracks: tracks}
		// Parallel rules share immutable joins for this sweep only. A disabled
		// or skipped family of checks pays no materialization cost.
		model.links = sync.OnceValue(func() []wireless.ClientView { return ix.ClientLinks(s) })
		model.nearby = sync.OnceValue(func() *roam.Neighbourhood { return in.roaming.Neighbourhood(s) })
		model.observed = in.observations(collect, witnesses != nil)
		if collect {
			model.hardware = apHardware(s)
		}
		a, err := in.engine.Run(ctx, model, cov)
		model.complete(&a)
		r.Controllers = append(r.Controllers, ControllerReport{Controller: s.Controller, Assessment: a, observed: model.observed, hardware: model.hardware})
		if err != nil {
			return r, fmt.Errorf("health: %w", err)
		}
	}
	return r, nil
}

func slicesSortByName(ts []wireless.ServiceTemplate) {
	slices.SortFunc(ts, func(a, b wireless.ServiceTemplate) int { return cmp.Compare(a.Name, b.Name) })
}
