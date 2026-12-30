package health

import (
	"cmp"
	"slices"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless"
)

// Priority is the order of work during a shift. It never changes severity,
// a rule outcome, or the threshold used by monitoring.
type Priority uint8

// Shift priorities, in display order.
const (
	PriorityAct Priority = iota + 1
	PriorityWatch
	PriorityImprove
	PriorityVerify
)

// Occurrence borrows the unmodified finding and its controller. AP is the
// physical row that supplied the evidence, including a redundant observation.
type Occurrence struct {
	Finding      *assess.Finding
	Controller   wireless.Controller
	AP           *wireless.AccessPoint
	History      APHistory
	SharedIdle   bool
	TimeMismatch bool
}

// NeedsVerification reports whether the finding requires independent
// corroboration. A single AP registration cannot establish an outage.
func (o Occurrence) NeedsVerification() bool {
	return o.Finding == nil || o.priority() == PriorityVerify
}

// Issue groups related observations of one rule without merging away the
// individual subjects. APs counts only identifiable, corroborated objects
// and is meaningful for AP-specific findings.
type Issue struct {
	Rule        assess.RuleID
	Severity    assess.Severity
	Priority    Priority
	APs         int
	Controllers int
	Occurrences []Occurrence
}

type issueKey struct {
	rule     assess.RuleID
	severity assess.Severity
	priority Priority
}

type issueGroup struct {
	Issue
	controllers map[string]bool
	aps         map[*wireless.AccessPoint]bool
}

// Issues projects a report over the same authorized view. Pairing only
// affects the impact count. Both ends of a shared idle registration require
// verification even if one controller recorded a local state transition.
func (r Report) Issues(ix *wireless.Index, history map[*wireless.AccessPoint]APHistory) []Issue {
	view := ix.Tunnels()
	shared := make(map[*wireless.AccessPoint]bool)
	for v := range ix.Physical().AccessPoints() {
		if other := view.APPrimary(v.AP); other != nil && !v.AP.Running() {
			shared[v.AP], shared[other] = true, true
		}
	}
	groups := make(map[issueKey]*issueGroup)
	for _, row := range r.Controllers {
		s, _ := ix.Snapshot(row.Controller.Host)
		aps := namedAPs(s)
		for i := range row.Assessment.Findings {
			f := &row.Assessment.Findings[i]
			ap := subjectAP(aps, f.Subject)
			o := Occurrence{Finding: f, Controller: row.Controller, AP: ap, History: history[ap], SharedIdle: shared[ap], TimeMismatch: row.TimeMismatch(f.Rule)}
			k := issueKey{f.Rule, f.Severity, o.priority()}
			g := groups[k]
			if g == nil {
				g = &issueGroup{controllers: map[string]bool{}, aps: map[*wireless.AccessPoint]bool{}}
				g.Rule, g.Severity, g.Priority = k.rule, k.severity, k.priority
				groups[k] = g
			}
			g.recordControllers(ix, o)
			if ap != nil {
				g.aps[cmp.Or(view.APPrimary(ap), ap)] = true
			} else if detail := row.detail(*f); detail != nil {
				for _, sub := range detail.affected {
					if affected := subjectAP(aps, sub); affected != nil {
						g.aps[cmp.Or(view.APPrimary(affected), affected)] = true
					}
				}
			}
			g.Occurrences = append(g.Occurrences, o)
		}
	}
	issues := make([]Issue, 0, len(groups))
	for _, g := range groups {
		g.Controllers, g.APs = len(g.controllers), len(g.aps)
		slices.SortStableFunc(g.Occurrences, func(a, b Occurrence) int {
			if n := cmp.Compare(a.Controller.Host, b.Controller.Host); n != 0 {
				return n
			}
			return cmp.Compare(a.Finding.Subject.String(), b.Finding.Subject.String())
		})
		issues = append(issues, g.Issue)
	}
	slices.SortFunc(issues, func(a, b Issue) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(b.Severity, a.Severity),
			cmp.Compare(b.APs, a.APs), cmp.Compare(len(b.Occurrences), len(a.Occurrences)), cmp.Compare(a.Rule, b.Rule))
	})
	return issues
}

func namedAPs(s *wireless.Snapshot) map[string]*wireless.AccessPoint {
	if s == nil {
		return nil
	}
	byName := make(map[string]*wireless.AccessPoint, len(s.AccessPoints.Facts))
	for i := range s.AccessPoints.Facts {
		ap := &s.AccessPoints.Facts[i]
		if _, ok := byName[ap.Name]; ok || ap.Name == "" {
			byName[ap.Name] = nil
		} else {
			byName[ap.Name] = ap
		}
	}
	return byName
}

func subjectAP(aps map[string]*wireless.AccessPoint, s assess.Subject) *wireless.AccessPoint {
	for _, part := range s.Parts() {
		if part.Kind == "ap" {
			return aps[part.Key]
		}
	}
	return nil
}

func (o Occurrence) priority() Priority {
	if o.TimeMismatch {
		return PriorityVerify
	}
	switch o.Finding.Rule {
	case RuleAPNotRunning:
		if o.AP != nil && !o.SharedIdle && o.AP.TunnelRole != wireless.TunnelBackup &&
			(o.History.Class == APRecentlyIdle || o.History.Class == APFlapping) {
			return PriorityWatch
		}
		return PriorityVerify
	case RuleRadioDown, RuleDuplicateMAC, RuleRecentConflicts:
		return PriorityVerify
	case RuleLegacySecurity, RuleSharedKeyOnly, RuleLicenseLow, RuleCochannel, RuleBandImbalance, RulePolicyConflict:
		return PriorityImprove
	case RuleClientNoIPv4, RuleClientNoSession, RulePoorQualityShare, RuleCoverageHole, RulePingPong:
		return PriorityAct
	default:
		return PriorityWatch
	}
}

// One fleet finding is emitted only by the stable first controller.
// Recover every participant from the selected service index, never by
// parsing a localized description or the controller's display label.
func (g *issueGroup) recordControllers(ix *wireless.Index, o Occurrence) {
	g.controllers[o.Controller.Host] = true
	if o.Finding.Rule != RuleDuplicateMAC {
		return
	}
	for _, p := range o.Finding.Subject.Parts() {
		if p.Kind != "client" {
			continue
		}
		m, err := wireless.ParseMAC(p.Key)
		if err != nil {
			return
		}
		for _, c := range ix.Controllers(m) {
			g.controllers[c.Host] = true
		}
	}
}
