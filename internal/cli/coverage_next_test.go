package cli

import (
	"strings"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/inspect"
)

func TestCoverageFailuresStaySeparateFromAgeAndAttempts(t *testing.T) {
	t.Parallel()
	timeout := &environment.DimensionState{MemberFailure: failure.CodeTimeout, Status: evidence.StatusFailed, Fallback: true}
	complete := &environment.DimensionState{MemberFailure: failure.CodeTimeout, Status: evidence.StatusComplete}
	missing := &environment.DimensionState{MemberFailure: failure.CodeTimeout, Status: evidence.StatusNotRequested}
	lost := &environment.DimensionState{MemberFailure: failure.CodeUnreachable, Status: evidence.StatusFailed}
	rows := []inspect.Coverage{
		{Dimensions: []inspect.DimensionCoverage{
			{Dimension: wireless.DimensionAccessPoints, State: "fresh", Record: complete},
			{Dimension: wireless.DimensionConflicts, State: "fresh", Record: timeout},
			{Dimension: wireless.DimensionBlocked, State: "stale_evidence", Record: timeout},
			{Dimension: wireless.DimensionClients, State: "missing", Record: missing},
		}},
		{Dimensions: []inspect.DimensionCoverage{
			{Dimension: wireless.DimensionClients, State: "failed", Record: lost},
			{Dimension: wireless.DimensionConflicts, State: "stale_evidence", Record: timeout},
		}},
	}
	s := summarizeCoverage(rows)
	if s.fresh != 2 || s.stale != 2 || s.fallback != 3 || s.missing != 1 || s.failed != 1 {
		t.Fatalf("age and acquisition mixed: %+v", s)
	}
	text := historyText(t, func(a *app) error {
		a.coverageFailures(s)
		return nil
	}, "超时（timeout）· 本页 2 台 AC，3 项未完成", "无法连接（unreachable）· 本页 1 台 AC，1 项未完成")
	if strings.Count(text, "各项最近尝试") != 2 {
		t.Fatal(text)
	}
}

func TestUnlinkedAssessmentKeepsCoverageScope(t *testing.T) {
	t.Parallel()
	p := inspect.Page[inspect.Assessment]{
		Scope: inspect.Scope{Environment: "lab", DeviceKey: "selected", Devices: 1},
		Total: 1, Rows: []inspect.Assessment{{CollectionID: "attempt", Devices: 1, Outcomes: 18}},
	}
	text := historyText(t, func(a *app) error { return a.renderAssessments(p) },
		"0 / 18", "不能作为独立证据", "coverage --device-key selected --environment lab")
	if strings.Contains(text, "--all") || strings.Contains(text, "--collect") {
		t.Fatal(text)
	}
}
