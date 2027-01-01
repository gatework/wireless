package inspection

import "github.com/gatework/wireless/inspect"

// AssessmentPair selects only the newest two saved assessments. It never
// skips a partial round or substitutes older rows from another page. Compare
// still checks each subject, policy and underlying observation independently.
func AssessmentPair(p inspect.Page[inspect.Assessment]) (inspect.Query, string) {
	switch {
	case p.Offset != 0 || len(p.Rows) < 2 && p.Total >= 2:
		return inspect.Query{}, "assessment_pair_page_required"
	case len(p.Rows) > 0 && p.Rows[0].LinkedOutcomes == 0:
		return inspect.Query{}, "after_assessment_unlinked"
	case len(p.Rows) < 2:
		return inspect.Query{}, "assessment_pair_required"
	}
	before, after := p.Rows[1], p.Rows[0]
	switch {
	case len(p.Gaps) > 0 || p.Scope.Devices < 1 || before.Devices != p.Scope.Devices || after.Devices != p.Scope.Devices:
		return inspect.Query{}, "assessment_scope_incomplete"
	case before.LinkedOutcomes == 0:
		return inspect.Query{}, "before_assessment_unlinked"
	case !before.LinkedScopeComplete || !after.LinkedScopeComplete:
		return inspect.Query{}, "assessment_scope_incomplete"
	case before.LastObservedAt.IsZero() || !after.FirstObservedAt.After(before.LastObservedAt):
		return inspect.Query{}, "assessment_time_overlap"
	}
	q := inspect.Query{DeviceKey: p.Scope.DeviceKey, Before: before.CollectionID, After: after.CollectionID}
	if inspect.ValidateQuery("risk.compare", q) != nil {
		return inspect.Query{}, "assessment_pair_required"
	}
	return q, ""
}
