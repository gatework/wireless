package cli

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/bootstrap"
)

type inspectedCollection struct {
	id, root, name string
	members        map[string]inspectedMember
	partial        bool
}

func (a *app) healthIndex(ctx context.Context, collect bool, maxAge time.Duration) (*wireless.Index, *inspectedCollection, error) {
	if !collect {
		ix, err := a.index(ctx)
		if err != nil {
			return nil, nil, err
		}
		return a.withMissingControllers(ix), nil, nil
	}
	if a.snapshot != "" || a.offline {
		return nil, nil, errors.New("--collect 不能与 --snapshot 或 --offline 同用")
	}
	cfg, err := a.loadConfig(ctx, bootstrap.Options{Reuse: maxAge > 0})
	if err != nil {
		return nil, nil, err
	}
	if cfg.Snapshot != "" {
		return nil, nil, errors.New("--collect 与固定快照冲突")
	}
	result, collectErr := a.collect(ctx, nil, 0, a.json, maxAge, ops.Notify{}, "")
	if result.CollectionID == "" {
		return nil, nil, errors.Join(collectErr, errors.New("缺少本次采集记录"))
	}
	layout := nboot.Env{App: "wireless", Home: a.env.Home, Environ: nboot.Environ(a.env.Environ)}
	c := &inspectedCollection{id: result.CollectionID, root: layout.DatabaseTarget(layout.EnvironmentName(cfg.Environment)), name: layout.EnvironmentName(cfg.Environment), members: map[string]inspectedMember{}, partial: collectErr != nil}
	path, err := environment.Path(c.root, c.name)
	if err != nil {
		return nil, nil, err
	}
	var snapshots []*wireless.Snapshot
	vendor := cfg.Vendor()
	a.checkReceipts(result.Receipts)
	for _, r := range result.Receipts {
		key := r.DeviceKey()
		verified, err := environment.PinnedMember(ctx, path, environment.CollectionRef{Environment: c.name, Module: "wireless", ID: c.id}, key)
		if err != nil {
			return nil, nil, err
		}
		m := verified.Member
		host := r.Device.Mgmt.String()
		if _, exists := c.members[host]; exists {
			return nil, nil, errors.New("wireless: ambiguous assessment controller")
		}
		member := inspectedMember{key: key, dimensions: map[evidence.Dimension]witness{}}
		for _, dim := range m.Receipt.Dimensions {
			if dim.Status.Complete() {
				id := observations.Source(&m, c.id, dim.Dimension)
				member.dimensions[dim.Dimension] = witness{id, dim.ObservedAt}
			} else if dim.Status == evidence.StatusPartial {
				if member.partial == nil {
					member.partial = make(map[evidence.Dimension]witness)
				}
				member.partial[dim.Dimension] = witness{observations.PartialSource(&m, c.id, dim.Dimension), dim.ObservedAt}
			}
		}
		c.members[host] = member
		verifiedCapture := assessmentCapture(&verified)
		c.partial = c.partial || len(verifiedCapture.Outputs) != len(m.Capture.Outputs)
		c.partial = c.partial || r.Failure != ""
		snapshot, err := vendor.DecodeContext(ctx, verifiedCapture)
		if err != nil {
			return nil, nil, err
		}
		snapshots = append(snapshots, snapshot)
	}
	return wireless.NewIndex(snapshots...), c, nil
}

type witness struct {
	id string
	at time.Time
}
type inspectedMember struct {
	key        string
	dimensions map[evidence.Dimension]witness
	partial    map[evidence.Dimension]witness
}

func (c *inspectedCollection) clientWitnesses() map[string]health.ClientWitness {
	out := make(map[string]health.ClientWitness, len(c.members))
	for host, m := range c.members {
		w := m.dimensions[wireless.DimensionClients]
		ap := m.dimensions[wireless.DimensionAccessPoints]
		out[host] = health.ClientWitness{DeviceKey: m.key, ObservationID: w.id, ObservedAt: w.at, APObservationID: ap.id, APObservedAt: ap.at}
	}
	return out
}

// A multi-command rule is only as fresh as its oldest necessary witness.
func (m inspectedMember) source(meta assess.Meta) witness {
	// A reused supplemental table can influence the result without being
	// one of the required witnesses. Do not publish it as fresh evidence.
	if extra := health.Supplemental(meta.ID); extra != "" {
		if w, present := m.dimensions[extra]; present && w.id == "" {
			return witness{}
		}
	}
	var oldest witness
	for _, dim := range meta.Requires {
		if dim == health.DimensionFleetClients {
			continue
		}
		w := m.dimensions[dim]
		if w.id == "" {
			return witness{}
		}
		if oldest.id == "" || w.at.Before(oldest.at) {
			oldest = w
		}
	}
	return oldest
}

func (c *inspectedCollection) ruleStatus(r health.ControllerReport, o assess.RuleOutcome, src witness) string {
	switch {
	case o.State != assess.RuleRan:
		return string(o.State)
	case src.id == "":
		return "incomplete"
	case o.Findings > 0:
		return "fail"
	case o.Rule == health.RuleDuplicateMAC && len(c.members) < 2:
		return "skipped"
	case r.Unobserved(o.Rule):
		return "unobserved"
	default:
		return "pass"
	}
}

func (c *inspectedCollection) record(ctx context.Context, report health.Report, in *health.Inspector) error {
	catalog, err := health.Catalog()
	if err != nil {
		return err
	}
	metas := map[assess.RuleID]assess.Meta{}
	for _, rule := range catalog.Metas() {
		metas[rule.ID] = rule
	}
	var findings []environment.Finding
	var objects []assess.Observation
	for _, r := range report.Controllers {
		m := c.members[r.Controller.Host]
		key := m.key
		if key == "" {
			return errors.New("wireless: missing assessment member")
		}
		observed := map[assess.RuleID]assess.Severity{}
		for _, finding := range r.Assessment.Findings {
			observed[finding.Rule] = max(observed[finding.Rule], finding.Severity)
		}
		for _, outcome := range r.Assessment.Rules {
			severity := observed[outcome.Rule]
			if severity == assess.SeverityUnset {
				severity = metas[outcome.Rule].Severity
			}
			meta := metas[outcome.Rule]
			src := m.source(meta)
			// Preserve a trace of the failed measurement without ever promoting it
			// to a valid observation, a fleet witness, or a positive decision.
			if outcome.State == assess.RuleSkipped && src.id == "" && len(meta.Requires) == 1 {
				src = m.partial[meta.Requires[0]]
			}
			status := c.ruleStatus(r, outcome, src)
			// A cached table can still explain a finding, but it cannot
			// witness an independent result for this collection.
			if status == "incomplete" {
				c.partial = true
			}
			base := assess.Observation{DeviceKey: key, Rule: string(outcome.Rule), Status: status, Severity: severity.String(), ObservationID: src.id, ObservedAt: src.at}
			rows := in.Outcomes(r, base)
			objects = append(objects, rows...)
			// A combined fleet finding is displayed only once, but its
			// contributing ACs each have an independently witnessed failure.
			if slices.ContainsFunc(rows, func(row assess.Observation) bool { return row.Status == "fail" }) {
				status = "fail"
			}
			findings = append(findings, environment.Finding{DeviceKey: key, Rule: string(outcome.Rule), Severity: severity.String(), Status: status})
		}
	}
	return environment.PublishEvaluation(ctx, c.root, c.name, c.id, findings, objects)
}

// Exclude mismatched commands before decoding. Even a supplementary table
// can change how the controller's authentication policy is interpreted.
func assessmentCapture(m *environment.VerifiedMember) capture.Capture {
	c := capture.Capture{Host: m.Device.Mgmt, DeviceKey: m.Receipt.DeviceKey()}
	if controller.ReceiptFailure(m.Receipt) != "" {
		return c
	}
	rejected := map[string]bool{}
	for _, d := range m.Receipt.Dimensions {
		for _, proof := range d.Commands {
			if d.Identity == cache.IdentityMismatch || proof.Identity == cache.IdentityMismatch {
				rejected[proof.Command] = true
			}
		}
	}
	for i, o := range m.Capture.Outputs {
		if i < len(m.Proofs) && m.Proofs[i].Identity != cache.IdentityMismatch && o.Identity != cache.IdentityMismatch && !rejected[o.Command] {
			c.Outputs = append(c.Outputs, o)
		}
	}
	return c
}

// An absent AC is a coverage gap. Rebuild the pairing view when adding
// placeholders so that already verified pairs keep their original scope.
func (a *app) withMissingControllers(ix *wireless.Index) *wireless.Index {
	full := a.fresh.IncludeMissing(ix)
	if full == ix {
		return ix
	}
	if a.cfg.Snapshot != "" {
		return full.ServiceView(nil)
	}
	return full.ServiceView(a.fresh.TunnelSources())
}
