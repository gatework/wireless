package cli

import (
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/inspect"
)

// Age and acquisition are independent. A failed attempt may have a still
// fresh fallback. Reusing it does not count as a new independent sample.
type coverageSummary struct {
	fresh, stale, missing, failed, clock int
	fallback, reused                     int
	failures                             map[failure.Code]coverageFailures
	repair                               []evidence.Dimension
	first                                int
	uniform                              bool
}

type coverageFailures struct {
	devices, dimensions int
}

// MemberFailure describes the controller's attempt. Some tables may have
// completed before another command failed. Keep those out of failure counts.
func attemptFailure(d inspect.DimensionCoverage) failure.Code {
	if r := d.Record; r != nil && r.Status == evidence.StatusFailed && r.MemberFailure.Valid() {
		return r.MemberFailure
	}
	return failure.CodeUnset
}

func summarizeCoverage(rows []inspect.Coverage) coverageSummary {
	s := coverageSummary{uniform: true, failures: make(map[failure.Code]coverageFailures)}
	for i, row := range rows {
		var dims []evidence.Dimension
		var seen []failure.Code
		for _, d := range row.Dimensions {
			if code := attemptFailure(d); code != failure.CodeUnset {
				n := s.failures[code]
				if !slices.Contains(seen, code) {
					seen = append(seen, code)
					n.devices++
				}
				n.dimensions++
				s.failures[code] = n
			}
			fallback := d.Record != nil && d.Record.Fallback
			if fallback {
				s.fallback++
			} else if r := d.Record; r != nil && (r.Source == cache.SourceReused || r.ObservedSource == cache.SourceReused) {
				s.reused++
			}
			switch d.State {
			case "fresh":
				s.fresh++
				if !fallback {
					continue
				}
			case "missing":
				s.missing++
			case "failed":
				s.failed++
			case "stale_evidence":
				s.stale++
			default:
				s.clock++
				continue
			}
			dims = append(dims, d.Dimension)
		}
		if i > 0 && !slices.Equal(s.repair, dims) {
			s.uniform = false
		}
		if len(s.repair) == 0 && len(dims) > 0 {
			s.first, s.repair = i, dims
		}
	}
	return s
}

func (a *app) coverageFailures(s coverageSummary) {
	if len(s.failures) == 0 {
		return
	}
	messages := term.Chinese()
	for _, code := range failure.Codes() {
		if n, ok := s.failures[code]; ok {
			a.printf(msgCoverageFailure, messages.Text(code.String()), code, n.devices, n.dimensions)
			if hint := coverageFailureHints[code]; hint != "" {
				a.printf("  %s\n", hint)
			}
		}
	}
}

// Only reuse the original selection if every authorized row is present and
// has the same gaps. Combining dissimilar rows would request healthy tables.
func (a *app) coverageNext(p inspect.Page[inspect.Coverage], s coverageSummary) {
	if s.clock > 0 {
		a.printf(msgCoverageClock)
	}
	if len(s.repair) == 0 {
		if s.clock == 0 && p.Total > 0 && len(p.Rows) == p.Total {
			if p.Scope.DeviceKey != "" {
				// assessment.list may have sent a device key here to look up
				// its current address. Do not send the operator in a circle.
				a.printf(msgAssessmentCollect, a.healthPreviewCommand(p.Scope.Environment, []string{"ip=" + p.Rows[0].Address.String()}))
			} else {
				a.printf(msgCoverageHistory, a.commandIn(p.Scope.Environment, a.controllers, "inspect", "assessment", "list"))
			}
		}
		return
	}
	targets, count := a.controllers, p.Total
	if !s.uniform || len(p.Rows) != p.Total || p.Scope.DeviceKey != "" {
		targets = []string{"ip=" + p.Rows[s.first].Address.String()}
		count = 1
	}
	if slices.Equal(s.repair, wireless.Dimensions()) {
		a.printf(msgCoverageHealth, count, a.healthPreviewCommand(p.Scope.Environment, targets))
		return
	}
	args := []string{"collect", "--dry-run", "--max-age", "0s"}
	if len(targets) == 0 {
		args = append(args, "--all")
	}
	for _, d := range s.repair {
		args = append(args, "--dimension", string(d))
	}
	a.printf(msgCoverageRepair, count, len(s.repair), a.commandIn(p.Scope.Environment, targets, args...))
}

func (a *app) healthPreviewCommand(environment string, targets []string) string {
	args := []string{"health", "--dry-run"}
	if len(targets) == 0 {
		args = append(args, "--all")
	}
	return a.commandIn(environment, targets, args...)
}
