package cli

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/inspection"
)

// Only the interactive shortcut discovers IDs. Never skip a newer partial
// assessment to find a more convenient pair. The actual comparison still
// verifies each rule, object, policy and observation under its own scope.
func (a *app) resolveComparison(ctx context.Context, rt inspection.Runtime, args map[string]any) error {
	item := inspection.AssessmentList().Operation(rt)
	reg, err := op.NewRegistry([]op.Operation{item})
	if err != nil {
		return err
	}
	query := map[string]any{"limit": 2}
	for _, k := range []string{"environment", "device_key"} {
		if value, ok := args[k]; ok {
			query[k] = value
		}
	}
	doc, err := reg.Call(ctx, item.ID, query, nil)
	if err != nil {
		return err
	}
	p, ok := doc["result"].(inspect.Page[inspect.Assessment])
	if !ok {
		if !a.json {
			if err := a.renderInspectionIssues(doc); err != nil {
				return err
			}
			key, _ := args["device_key"].(string)
			a.printf(msgHistoryNext, a.nextCommand(savedDevice([]string{"inspect", "assessment", "list"}, inspect.Scope{DeviceKey: key})...))
		}
		return errIncomplete
	}
	if reason := pairGap(p); reason != "" {
		if !a.json {
			a.printf("%s", reason)
			a.printf(msgHistoryNext, a.commandIn(p.Scope.Environment, a.controllers, savedDevice([]string{"inspect", "assessment", "list"}, p.Scope)...))
		}
		return errIncomplete
	}
	args["before"], args["after"] = p.Rows[1].CollectionID, p.Rows[0].CollectionID
	args["environment"] = p.Scope.Environment
	return nil
}

func pairGap(p inspect.Page[inspect.Assessment]) string {
	if len(p.Rows) > 0 && p.Rows[0].LinkedOutcomes == 0 {
		return msgCompareUnlinked
	}
	if len(p.Rows) < 2 {
		return msgCompareNeedTwo
	}
	before, after := p.Rows[1], p.Rows[0]
	if len(p.Gaps) != 0 || p.Scope.Devices < 1 || before.Devices != p.Scope.Devices || after.Devices != p.Scope.Devices {
		return msgComparePartial
	}
	if before.LinkedOutcomes == 0 {
		return msgCompareBeforeUnlinked
	}
	if before.LastObservedAt.IsZero() || !after.FirstObservedAt.After(before.LastObservedAt) {
		return msgCompareOverlap
	}
	return ""
}

// The registry has already validated and authorized this page. Do not
// issue another query for totals or expand a command's selected scope.
func (a *app) renderSavedInspection(doc map[string]any) error {
	switch p := doc["result"].(type) {
	case inspect.Page[inspect.Assessment]:
		return a.renderAssessments(p)
	case inspect.Page[inspect.Transition]:
		return a.renderComparison(p)
	case nil:
		if err := a.renderInspectionIssues(doc); err != nil {
			return err
		}
		a.printf(msgHistoryUnavailable)
		return nil
	default:
		return op.ErrResult
	}
}

func (a *app) renderAssessments(p inspect.Page[inspect.Assessment]) error {
	if p.Total == 0 {
		a.printf(msgAssessmentNone)
		a.baselinePreview(p.Scope)
		return nil
	}
	a.printf(msgAssessmentSummary, p.Total, len(p.Rows))
	a.printf(msgSavedScope, p.Scope.Environment, p.Scope.Devices, p.Offset, p.Limit)
	if len(p.Rows) == 0 {
		savedPage(a, savedDevice([]string{"inspect", "assessment", "list"}, p.Scope), p)
		return nil
	}
	t := newTable(headAssessments...)
	for _, row := range p.Rows {
		t.add(row.CollectionID, strconv.Itoa(row.Devices), (&observationRange{first: row.FirstObservedAt, last: row.LastObservedAt}).text(), fmt.Sprintf("%d / %d", row.LinkedOutcomes, row.Outcomes))
	}
	if err := t.render(a.env.Stdout); err != nil {
		return err
	}
	if p.NextOffset > 0 {
		savedPage(a, savedDevice([]string{"inspect", "assessment", "list"}, p.Scope), p)
	}
	switch {
	case p.Rows[0].LinkedOutcomes == 0:
		a.printf(msgCompareUnlinked)
		a.coverageForAssessment(p.Scope)
		if p.Scope.DeviceKey == "" {
			a.baselinePreview(p.Scope)
		}
	case p.Total < 2:
		a.printf(msgAssessmentOne)
		a.baselinePreview(p.Scope)
	case len(p.Rows) > 1:
		if reason := pairGap(p); reason != "" {
			a.printf("%s", reason)
			a.baselinePreview(p.Scope)
			return nil
		}
		// Rows sort newest first. Readers still verify the observation clocks.
		compare := []string{"inspect", "risk", "compare", "--before", p.Rows[1].CollectionID, "--after", p.Rows[0].CollectionID}
		a.printf(msgHistoryNext, a.commandIn(p.Scope.Environment, a.controllers, savedDevice(compare, p.Scope)...))
	default:
		a.printf(msgAssessmentHint, a.commandIn(p.Scope.Environment, a.controllers, savedDevice([]string{"inspect", "risk", "compare"}, p.Scope)...))
	}
	return nil
}

func (a *app) baselinePreview(s inspect.Scope) {
	if s.DeviceKey != "" {
		// A collection selector cannot express an opaque device key.
		a.coverageForAssessment(s)
		return
	}
	a.printf(msgAssessmentCollect, a.healthPreviewCommand(s.Environment, a.controllers))
}

func (a *app) coverageForAssessment(s inspect.Scope) {
	a.printf(msgAssessmentCoverage, a.commandIn(s.Environment, a.controllers, savedDevice([]string{"coverage"}, s)...))
}

func savedDevice(args []string, scope inspect.Scope) []string {
	if scope.DeviceKey != "" {
		args = append(args, "--device-key", scope.DeviceKey)
	}
	return args
}

func savedPage[T any](a *app, args []string, p inspect.Page[T]) {
	msg, offset := msgHistoryMore, p.NextOffset
	if len(p.Rows) == 0 {
		a.printf(msgSavedEmptyPage, p.Total)
		msg, offset = msgHistoryNext, 0
	}
	args = append(args, "--offset", strconv.Itoa(offset), "--limit", strconv.Itoa(p.Limit))
	a.printf(msg, a.commandIn(p.Scope.Environment, a.controllers, args...))
}

func (a *app) renderComparison(p inspect.Page[inspect.Transition]) error {
	counts := map[string]int{}
	t := newTable(headComparison...)
	for _, row := range p.Rows {
		state, reason := comparisonState(row)
		counts[state]++
		t.add(compareStates[state], row.Rule, a.inspectionKey(row.Object.DeviceKey), a.comparisonObject(row.Object),
			comparisonOutcome(row.Before), comparisonOutcome(row.After), dash(comparisonReason(reason)))
	}
	switch {
	case slices.Contains(p.Gaps, "before_assessment_unavailable"):
		a.printf(msgCompareNoBaseline)
	case p.Total == 0 && len(p.Gaps) > 0:
		a.printf(msgCompareNoEvidence)
	case p.Total == 0:
		a.printf(msgCompareNoChanges)
	default:
		a.printf(msgComparisonSummary, counts["new"], counts["persistent"], counts["resolved"], counts["incomparable"], p.Total)
	}
	s := p.Scope
	a.printf(msgSavedScope, s.Environment, s.Devices, p.Offset, p.Limit)
	a.printf(msgCompareScope, s.Before, s.After, len(p.Observations))
	for _, gap := range p.Gaps {
		a.printf(msgSavedGaps, comparisonReason(gap))
	}
	args := savedDevice([]string{"inspect", "risk", "compare", "--before", s.Before, "--after", s.After}, s)
	if s.Rule != "" {
		args = append(args, "--rule", s.Rule)
	}
	if len(p.Rows) == 0 && p.Total > 0 {
		savedPage(a, args, p)
		return nil
	}
	if len(p.Rows) > 0 {
		if err := t.render(a.env.Stdout); err != nil {
			return err
		}
		a.printf(msgCompareInScope)
	}
	if p.NextOffset > 0 {
		savedPage(a, args, p)
	}
	a.comparisonNext(p, counts)
	return nil
}

func (a *app) comparisonNext(p inspect.Page[inspect.Transition], counts map[string]int) {
	if counts["resolved"] > 0 {
		a.printf(msgCompareImpact)
	}
	switch {
	case len(p.Gaps) > 0 || counts["incomparable"] > 0:
		a.printf(msgCompareIncomparable)
	case counts["new"]+counts["persistent"] > 0:
		a.printf(msgCompareCandidate)
	}
	if len(p.Gaps) > 0 || p.Total == 0 || counts["incomparable"] > 0 {
		a.printf(msgHistoryNext, a.nextCommand(savedDevice([]string{"inspect", "assessment", "list"}, p.Scope)...))
		return
	}
	args := savedDevice([]string{"inspect", "risk", "list", "--collection-id", p.Scope.After}, p.Scope)
	if p.Scope.Rule != "" {
		args = append(args, "--rule", p.Scope.Rule)
	}
	a.printf(msgHistoryNext, a.nextCommand(args...))
}

// The domain comparison verifies policy, object continuity and supporting
// evidence. Never render a missing or incomplete outcome as a recovery.
func comparisonState(row inspect.Transition) (string, string) {
	if row.State == "resolved" {
		b, a := row.Before, row.After
		if b == nil || a == nil || b.Status != "fail" || a.Status != "pass" || row.Reason != "" ||
			b.ObservationID == "" || a.ObservationID == "" || b.ObservationID == a.ObservationID || b.ObservedAt.IsZero() || !a.ObservedAt.After(b.ObservedAt) {
			return "incomparable", firstNonEmpty(row.Reason, "not_assessed")
		}
	}
	return row.State, row.Reason
}

func (a *app) comparisonObject(o inspect.ObjectRef) string {
	if o.MAC != "" {
		return o.MAC
	}
	kind := firstNonEmpty(compareObjects[o.Kind], o.Kind)
	if o.RadioID > 0 {
		kind = fmt.Sprintf(msgCompareRadio, o.RadioID)
	}
	key := firstNonEmpty(o.APKey, o.ObjectKey)
	if !a.verbose {
		key = clip(key, 12)
	}
	return strings.TrimSpace(kind + " " + key)
}

func comparisonOutcome(o *inspect.Outcome) string {
	if o == nil {
		return msgCompareNull
	}
	state := firstNonEmpty(compareOutcomes[o.Status], o.Status)
	if o.Status == "fail" && severityWords[o.Severity] != "" {
		return state + "·" + severityWords[o.Severity]
	}
	return state
}

func comparisonReason(code string) string {
	if rule, ok := strings.CutPrefix(code, "not_assessed_"); ok {
		return msgCompareRuleGap + " " + rule
	}
	return firstNonEmpty(compareReasons[code], code)
}
