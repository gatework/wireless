package workflow

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
)

// MaxStations bounds both the input list and the distinct MACs it can resolve.
const MaxStations = 500

// ErrTooManyStations reports expansion beyond the batch limit.
var ErrTooManyStations = errors.New("workflow: expanded station limit exceeded")

// StationScope binds a controller selection to the evidence used to resolve
// each station. Incomplete prevents inference. UnknownOnline prevents kicks.
type StationScope struct {
	Controllers       []device.Device
	UnknownOnline     []string
	Incomplete        []string
	Index             *wireless.Index
	identityConflicts []string
}

// StationPlanDimensions are the tables used to infer a station and its associations.
func StationPlanDimensions() []evidence.Dimension {
	return []evidence.Dimension{wireless.DimensionClients, wireless.DimensionDot1X, wireless.DimensionMAC}
}

// Only selected observations establish the controller identity. A failed
// attempt or an optional diagnostic table is not a station observation.
func stationIdentityMismatch(r *cache.Receipt) bool {
	if r == nil {
		return false
	}
	unscoped := r.Identity == cache.IdentityMismatch
	for _, dim := range r.Dimensions {
		if dim.Identity != cache.IdentityMismatch && !slices.ContainsFunc(dim.Commands, func(c cache.CommandReceipt) bool {
			return c.Identity == cache.IdentityMismatch
		}) {
			continue
		}
		if slices.Contains(StationPlanDimensions(), dim.Dimension) {
			return true
		}
		unscoped = false
	}
	return unscoped
}

// SelectStations uses the final selection after prompt exclusions. An absent
// inventory permits standalone captures. An empty selection never does.
func SelectStations(
	selected map[netip.Addr]device.Device,
	fresh Freshness,
	ix *wireless.Index,
	fixed bool,
) StationScope {
	var scope StationScope
	all := ix.Snapshots()
	byHost := make(map[string]*wireless.Snapshot, len(all))
	for _, s := range all {
		host := s.Controller.Host
		if _, seen := byHost[host]; seen {
			// A host-only selection cannot choose between different views.
			byHost[host] = nil
		} else {
			byHost[host] = s
		}
	}
	var snaps []*wireless.Snapshot
	for _, row := range fresh.Controllers {
		d := row.Device
		if selected != nil {
			var ok bool
			d, ok = selected[d.Mgmt]
			if !ok {
				continue
			}
		}
		host := d.Mgmt.String()
		s, found := byHost[host]
		if found && s == nil || stationIdentityMismatch(row.Receipt) {
			// Keep the selected scope visible, but never index facts from
			// the wrong controller or silently issue a smaller batch.
			scope.identityConflicts = append(scope.identityConflicts, host)
			scope.Controllers = append(scope.Controllers, d)
			continue
		}
		onlineKnown := found && completeAssociations(row, s)
		if !onlineKnown || !s.Dot1X.Status.Complete() || len(s.Dot1X.Issues) != 0 ||
			!s.MAC.Status.Complete() || len(s.MAC.Issues) != 0 {
			scope.Incomplete = append(scope.Incomplete, host)
		}
		// A missing fixed member is not a target, even for a typed MAC.
		if fixed && (!found || row.Receipt == nil || row.Receipt.Source == cache.SourceUnavailable) {
			continue
		}
		if !onlineKnown {
			scope.UnknownOnline = append(scope.UnknownOnline, host)
		}
		if found {
			snaps = append(snaps, s)
		}
		scope.Controllers = append(scope.Controllers, d)
	}
	slices.SortFunc(scope.Controllers, device.Compare)
	scope.Index = ix
	if !slices.Equal(snaps, all) {
		scope.Index = wireless.NewIndex(snaps...)
	}
	return scope
}

func completeAssociations(row ControllerFreshness, s *wireless.Snapshot) bool {
	// A fallback from an unsuccessful refresh cannot establish that an
	// association is still active. Explicit snapshot reads use stored facts.
	if row.Receipt == nil || row.Failure != "" || row.Receipt.Failure != "" ||
		row.Attempt != nil && row.Attempt.Failure != "" {
		return false
	}
	source := row.Receipt.Source
	usable := source == cache.SourceStored || source == cache.SourceCollected || source == cache.SourceReused
	return usable && s.Clients.Status.Complete() && len(s.Clients.Issues) == 0
}

// StationIssue explains why an input could not be safely resolved.
type StationIssue struct {
	Input            string
	Candidates       []wireless.Target
	Missing          []string
	Ambiguous        bool
	IdentityMismatch bool
}

// Resolve prevents partially valid batches and retains every independent
// reason for matching a MAC. Conflict history never supplies a target.
func (s StationScope) Resolve(inputs []string, all bool) ([]wireless.Target, []StationIssue, error) {
	if len(s.identityConflicts) > 0 {
		return nil, []StationIssue{{IdentityMismatch: true, Missing: s.identityConflicts}}, nil
	}
	var targets []wireless.Target
	var issues []StationIssue
	seen := make(map[wireless.MAC]int)
	for _, input := range inputs {
		q, err := wireless.ParseQuery(input)
		if err != nil {
			return nil, nil, err
		}
		found := s.Index.Resolve(q)
		_, typed := q.MAC()
		candidates := wireless.Actionable(found)
		ambiguous := slices.ContainsFunc(found, func(t wireless.Target) bool { return t.Ambiguous })
		incomplete := !typed && len(s.Incomplete) != 0
		if ambiguous || incomplete || len(candidates) == 0 || len(candidates) > 1 && !all {
			issue := StationIssue{Input: input, Candidates: found, Ambiguous: ambiguous}
			if !typed {
				issue.Missing = s.Incomplete
			}
			issues = append(issues, issue)
			continue
		}
		for _, t := range candidates {
			if i, ok := seen[t.MAC]; ok {
				targets[i].Evidence = append(targets[i].Evidence, t.Evidence...)
				continue
			}
			if len(targets) >= MaxStations {
				return nil, nil, ErrTooManyStations
			}
			t.Online = slices.DeleteFunc(t.Online, func(c wireless.Controller) bool {
				return slices.Contains(s.UnknownOnline, c.Host)
			})
			seen[t.MAC] = len(targets)
			targets = append(targets, t)
		}
	}
	if len(issues) != 0 {
		return nil, issues, nil
	}
	for i := range targets {
		slices.Sort(targets[i].Evidence)
		targets[i].Evidence = slices.Compact(targets[i].Evidence)
	}
	slices.SortFunc(targets, func(a, b wireless.Target) int { return bytes.Compare(a.MAC[:], b.MAC[:]) })
	return targets, nil, nil
}

// StationPlans renders the explicitly selected controllers in a stable order.
// A standalone kick always needs at least one confirmed association.
func (s StationScope) StationPlans(
	kind action.Kind,
	targets []wireless.Target,
	v action.Renderer,
	now time.Time,
	author, ticket string,
) ([]*change.Plan[action.State], error) {
	if len(s.identityConflicts) > 0 {
		return nil, action.ErrInvalid
	}
	var plans []*change.Plan[action.State]
	for _, t := range targets {
		online := func(d device.Device) bool {
			return slices.ContainsFunc(t.Online, func(c wireless.Controller) bool { return c.Host == d.Mgmt.String() })
		}
		controllers := s.Controllers
		if kind == action.KindKick {
			controllers = slices.DeleteFunc(slices.Clone(controllers), func(d device.Device) bool { return !online(d) })
		}
		meta := change.Meta{
			ID:     fmt.Sprintf("%s-%s-%s", kind, now.Format("20060102T150405Z"), t.MAC.Hex()),
			Author: author, Ticket: ticket, Reason: string(kind), Created: now,
		}
		batch, err := action.Batch(meta, kind, t.MAC, controllers, online, v)
		if err != nil {
			return nil, err
		}
		plans = append(plans, batch...)
	}
	return plans, nil
}
