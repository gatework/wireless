package cli

import (
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/inspection"
)

func (a *app) addDutyReads(root *cobra.Command) {
	for _, spec := range inspection.Specs() {
		if strings.Contains(spec.Name, ".") {
			continue
		}
		cmd := spec.Command()
		cmd.Example = dutyExamples[spec.Name]
		offlineInspection(cmd)
		cmd.RunE = func(cmd *cobra.Command, _ []string) error { return a.inspect(cmd, spec) }
		root.AddCommand(cmd)
	}
}

func dutyTime(at time.Time) string {
	if at.IsZero() {
		return "-"
	}
	return at.UTC().Format("2006-01-02 15:04:05Z")
}

func (a *app) renderCoverage(v inspectionView, p inspect.Page[inspect.Coverage]) error {
	a.printf(msgCoverageScope, p.Scope.Environment, p.Total, len(p.Rows))
	args := savedDevice([]string{v.spec.Name}, p.Scope)
	if a.verbose {
		args = append(args, "--verbose")
	}
	if len(p.Rows) == 0 && p.Total > 0 {
		savedPage(a, args, p)
		return nil
	}
	summary := summarizeCoverage(p.Rows)
	a.printf(msgCoverageTotals, summary.fresh, summary.stale, summary.missing, summary.failed, summary.clock, summary.fallback, summary.reused)
	a.coverageFailures(summary)
	if a.verbose || p.Total == 1 {
		if err := a.coverageDetails(p.Rows); err != nil {
			return err
		}
	} else {
		if err := a.coverageMatrix(p.Rows); err != nil {
			return err
		}
		more := []string{v.spec.Name, "--verbose", "--limit", strconv.Itoa(p.Limit), "--offset", strconv.Itoa(p.Offset)}
		a.printf(msgCoverageExpand, a.commandIn(p.Scope.Environment, a.controllers, more...))
	}
	a.coverageNext(p, summary)
	if p.NextOffset > 0 {
		savedPage(a, args, p)
	}
	return nil
}

func (a *app) renderRedundancy(v inspectionView, p inspect.Page[inspect.Redundancy]) error {
	if len(p.Rows) == 0 {
		if p.Total > 0 {
			savedPage(a, []string{v.spec.Name, "--collection-id", p.Scope.CollectionID}, p)
			return nil
		}
		a.printf(msgDutyUnknown, a.nextCommand("coverage"))
		return nil
	}
	r := p.Rows[0]
	if latest := r.Latest; latest != nil {
		a.printf(msgDutyAttempt, dutyTime(latest.At), latest.Members, r.Selected, latest.Failed)
	}
	a.printf(msgDutyBatch, p.Scope.CollectionID, r.Members, r.Selected)
	if !r.Complete {
		a.renderExpectations(r.Expectations)
		a.printf(msgDutyUnknown, a.nextCommand("coverage"))
		return nil
	}
	if r.Historical {
		a.printf(msgDutyHistorical)
	}
	if r.Stale {
		a.printf(msgDutyExpired)
	}
	a.printf(msgDutySummary, dutyTime(r.First), dutyTime(r.Last), r.Observations, r.Objects, r.Observations-r.Objects)
	a.printf(msgDutyPairs, r.Paired, r.RoleConflicts, r.SharedIdle, r.MasterOnly, r.BackupOnly, r.Unknown)
	if len(r.Expectations) == 0 {
		a.printf(msgDutyOneSide)
	} else {
		a.renderExpectations(r.Expectations)
	}
	for _, sample := range r.Samples {
		a.printf(msgDutySample, peerRelations[sample.Relation], a.inspectionKey(sample.Object.DeviceKey), a.inspectionKey(sample.Object.APKey), dash(sample.TunnelRole), dash(sample.State))
	}
	if len(r.Samples) > 0 {
		obj := r.Samples[0].Object
		a.printf(msgHistoryNext, a.nextCommand("inspect", "ap", "peers", "--collection-id", p.Scope.CollectionID, "--device-key", obj.DeviceKey, "--ap-key", obj.APKey))
	}
	return nil
}

func (a *app) renderExpectations(checks []inspect.RedundancyCheck) {
	if len(checks) == 0 {
		return
	}
	a.printf(msgDutyExpectations)
	for _, check := range checks {
		keys := make([]string, len(check.DeviceKeys))
		for i, key := range check.DeviceKeys {
			keys[i] = a.inspectionKey(key)
		}
		reason := firstNonEmpty(dutyExpectedReason[check.Reason], inspectionReason(check.Reason))
		a.printf(msgDutyExpected, dutyMode[check.Mode], strings.Join(keys, " / "), inspectVerdicts[check.Verdict], reason)
		if check.RoleConflicts+check.UnexpectedPeers+check.Unverified > 0 {
			a.printf(msgDutyDifferences, check.Paired, check.RoleConflicts, check.UnexpectedPeers, check.Unverified)
		}
	}
}

func (a *app) coverageDetails(rows []inspect.Coverage) error {
	messages := term.Chinese()
	for _, row := range rows {
		a.printf(msgCoverageDevice, row.Address, a.inspectionKey(row.DeviceKey))
		t := newTable(headDutyCoverage...)
		for _, d := range row.Dimensions {
			source, attempt, at := "-", "-", "-"
			if s := d.Record; s != nil {
				source = firstNonEmpty(dutySource[s.ObservedSource], dutySource[s.Source], "-")
				if s.Fallback {
					source = msgDutyFallback
				}
				if s.Source == cache.SourceReused && !s.Fallback {
					source = msgDutyReused
				}
				if s.Fallback && (!s.Status.Complete() || s.MemberFailure != "") {
					source = msgDutyFailed + source
				}
				at, attempt = dutyTime(s.ObservedAt), dutyTime(s.AttemptAt)
			}
			reason := "-"
			if code := attemptFailure(d); code != failure.CodeUnset {
				reason = messages.Text(code.String())
			}
			t.add(dutyDimension[d.Dimension], dutyState[d.State], source, attempt, reason, at, (time.Duration(d.TTLSeconds) * time.Second).String())
		}
		if err := t.render(a.env.Stdout); err != nil {
			return err
		}
	}

	return nil
}

func (a *app) coverageMatrix(rows []inspect.Coverage) error {
	head := []string{"AC"}
	for _, dim := range wireless.Dimensions() {
		head = append(head, dutyDimension[dim])
	}
	t := newTable(head...)
	for _, row := range rows {
		cells := []string{row.Address.String()}
		for _, d := range row.Dimensions {
			label := dutyState[d.State]
			if s := d.Record; s != nil {
				switch {
				case s.Fallback:
					label += msgDutyBack
				case s.ObservedSource == cache.SourceReused || s.Source == cache.SourceReused:
					label += msgDutyReuse
				}
			}
			cells = append(cells, label)
		}
		t.add(cells...)
	}
	return t.render(a.env.Stdout)
}
