package cli

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	native "github.com/gatework/netops/v2/operator"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/inspect"
)

type healthStats struct {
	ran, skipped, disabled, failed, optional, partial, total int
	highest                                                  assess.Severity
	counts                                                   map[assess.Severity]int
	gaps                                                     map[assess.RuleID][]ruleGap
	incomplete, collectionPartial                            bool
	unaligned                                                int
}

type ruleGap struct {
	controller wireless.Controller
	outcome    assess.RuleOutcome
	clock      bool
}

// A rule may run on a subset. Missing optional roaming history is still
// visible in coverage, but by itself has never forced an incomplete exit.
func summarizeHealth(report health.Report) healthStats {
	s := healthStats{counts: make(map[assess.Severity]int), gaps: make(map[assess.RuleID][]ruleGap)}
	for _, row := range report.Controllers {
		for _, f := range row.Assessment.Findings {
			s.total++
			s.highest = max(s.highest, f.Severity)
			s.counts[f.Severity]++
		}
		for _, o := range row.Assessment.Rules {
			clock := o.State == assess.RuleRan && row.TimeMismatch(o.Rule)
			switch o.State {
			case assess.RuleRan:
				s.ran++
				if clock {
					s.unaligned++
				}
				if len(o.Missing) > 0 {
					s.partial++
				} else if !clock {
					continue
				}
			case assess.RuleDisabled:
				s.disabled++
				continue
			case assess.RuleSkipped:
				s.skipped++
			case assess.RuleFailed:
				s.failed++
			}
			s.gaps[o.Rule] = append(s.gaps[o.Rule], ruleGap{row.Controller, o, clock})
			if clock && len(o.Missing) == 0 {
				// Advisory for ordinary reads. The original rule still ran.
				continue
			}
			if o.State == assess.RuleSkipped && len(o.Missing) == 1 && o.Missing[0] == health.DimensionRoaming {
				s.optional++
			} else {
				s.incomplete = true
			}
		}
	}
	return s
}

func (g ruleGap) text(ix *wireless.Index) string {
	o := g.outcome
	if o.State == assess.RuleFailed {
		return msgEvidenceFailed + " " + string(o.Reason)
	}
	var dims []string
	if g.clock {
		dims = append(dims, msgEvidenceClock)
	}
	s, ok := ix.Snapshot(g.controller.Host)
	for _, d := range o.Missing {
		switch d {
		case health.DimensionRoaming:
			dims = append(dims, msgEvidenceRoaming)
		case "observation_time_mismatch":
			dims = append(dims, msgEvidenceClock)
		default:
			label := string(d)
			if ok && d != health.DimensionFleetClients {
				status, _, _ := s.Observed(d)
				reason := msgEvidenceTable
				if status.Complete() {
					reason = measurementGap(o.Rule)
				}
				label += " " + reason
			}
			dims = append(dims, label)
		}
	}
	if len(dims) > 0 {
		return strings.Join(dims, ", ")
	}
	return firstNonEmpty(string(o.Reason), msgEvidenceMissing)
}

// A complete table can lack the measurements needed for an individual
// check. Do not tell the operator to re-collect a table that is present.
func measurementGap(id assess.RuleID) string {
	switch id {
	case health.RuleAPEchoLoss:
		return msgEvidenceEcho
	case health.RuleRadioDown, health.RuleRadioBusy, health.RuleCochannel, health.RulePolicyConflict:
		return msgEvidenceRadio
	case health.RuleClientNoSession:
		return msgEvidenceAdmission
	default:
		return msgEvidenceIdentity
	}
}

func (a *app) renderGaps(ix *wireless.Index, stats healthStats, v healthView) error {
	if len(stats.gaps) == 0 {
		if stats.ran > 0 && !stats.collectionPartial {
			a.printf(msgEvidenceClean)
		}
		return nil
	}
	t := newTable(headEvidence...)
	n := 0
	for _, id := range slices.Sorted(maps.Keys(stats.gaps)) {
		gaps := stats.gaps[id]
		if v.detail {
			for _, g := range gaps {
				n++
				if v.limit > 0 && n > v.limit {
					continue
				}
				a.printf(msgEvidenceDetail, g.controller.Label(), id, g.outcome.State, g.text(ix))
			}
			continue
		}
		n++
		if v.limit > 0 && n > v.limit {
			continue
		}
		var reasons []string
		for _, g := range gaps {
			if reason := g.text(ix); !slices.Contains(reasons, reason) {
				reasons = append(reasons, reason)
			}
		}
		t.add(firstNonEmpty(shiftRules[id].title, string(id)), fmt.Sprint(len(gaps)), clip(strings.Join(reasons, " / "), 40))
	}
	if !v.detail {
		if err := t.render(a.env.Stdout); err != nil {
			return err
		}
	}
	if v.limit > 0 && n > v.limit {
		a.printf(msgMoreGaps, v.limit, n)
	}
	a.printf(msgHealthStep, a.nextCommand("status"))
	return nil
}

// Use the same authenticated reader as inspect assessment list. Look up
// only devices whose current and archived identities are both in scope.
func (a *app) showBaseline(ctx context.Context, collection string) {
	switch {
	case collection != "":
		a.printf(msgBaselineSaved, collection, a.nextCommand("inspect", "assessment", "list"))
		return
	case a.cfg.Snapshot != "":
		a.printf(msgBaselineFixed)
		return
	case a.fresh == nil:
		a.printf(msgBaselineUnknown)
		return
	}
	path, err := a.historyPath(a.cfg)
	if err != nil || path == "" {
		a.printf(msgBaselineUnknown)
		return
	}
	targets, _ := a.trackScope()
	allow := native.DeviceAuthorization(ctx)
	r := inspect.Reader{Path: path, Environment: layoutFor(a.env).EnvironmentName(a.cfg.Environment),
		Devices: targets, Authorize: func(d device.Device) bool {
			return a.selector.Match(d) && (allow == nil || allow("wireless", d))
		}}
	p, err := r.Assessments(ctx, inspect.Query{Limit: 2})
	switch {
	case err != nil || len(p.Gaps) != 0:
		a.printf(msgBaselineUnknown)
	case p.Total == 0:
		a.printf(msgBaselineNone)
		a.baselinePreview(p.Scope)
	case len(p.Rows) > 0 && p.Rows[0].LinkedOutcomes == 0:
		a.printf(msgCompareUnlinked)
		a.coverageForAssessment(p.Scope)
	case pairGap(p) == "":
		a.printf(msgBaselineCount, p.Total, a.commandIn(p.Scope.Environment, a.controllers, "inspect", "risk", "compare"))
	default:
		a.printf(msgBaselineCount, p.Total, a.commandIn(p.Scope.Environment, a.controllers, "inspect", "assessment", "list"))
	}
}

type observationRange struct{ first, last time.Time }

func (r *observationRange) add(t time.Time) {
	if t.IsZero() {
		return
	}
	if r.first.IsZero() || t.Before(r.first) {
		r.first = t
	}
	if t.After(r.last) {
		r.last = t
	}
}

func (r *observationRange) text() string {
	if r.first.IsZero() {
		return msgEvidenceSource
	}
	if r.first.Equal(r.last) {
		return timeCell(r.first.UTC()) + " UTC"
	}
	return timeCell(r.first.UTC()) + " ~ " + timeCell(r.last.UTC()) + " UTC"
}

func (a *app) observationSummary(ix *wireless.Index) {
	var window observationRange
	for _, s := range ix.Snapshots() {
		for _, dim := range wireless.Dimensions() {
			window.add(s.ObservedAt(dim))
		}
	}
	stale, fallback, failed := 0, 0, 0
	if a.fresh != nil && (a.cfg == nil || a.cfg.Snapshot == "") {
		for _, row := range a.fresh.Controllers {
			if len(row.Stale) > 0 {
				stale++
			}
			if row.Failure != "" {
				failed++
			}
			for _, d := range row.Evidence {
				if d.Fallback {
					fallback++
					break
				}
			}
		}
	}
	if window.first.IsZero() {
		a.printf(msgObservationUnknown)
	} else {
		a.printf(msgObservationWindow, window.text())
	}
	if stale+fallback+failed > 0 {
		a.printf(msgObservationStale, stale, fallback, failed)
	}
}

func traceOf(ix *wireless.Index, o health.Occurrence, meta assess.Meta) string {
	s, ok := ix.Snapshot(o.Controller.Host)
	if !ok {
		return msgEvidenceSource
	}
	var parts []string
	for _, dim := range meta.Requires {
		switch dim {
		case health.DimensionRoaming:
			parts = append(parts, msgHealthHistory)
		case health.DimensionFleetClients:
			parts = append(parts, string(dim))
		default:
			r := observationRange{}
			r.add(s.ObservedAt(dim))
			parts = append(parts, string(dim)+" "+r.text())
		}
	}
	return strings.Join(parts, " / ")
}
