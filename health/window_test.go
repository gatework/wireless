package health_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func ruleOutcome(t *testing.T, r health.ControllerReport, id assess.RuleID) assess.RuleOutcome {
	t.Helper()
	for _, v := range r.Assessment.Rules {
		if v.Rule == id {
			return v
		}
	}
	t.Fatalf("missing rule %s", id)
	return assess.RuleOutcome{}
}

func witnessed(t *testing.T, s *wireless.Snapshot) health.ControllerReport {
	t.Helper()
	in, err := health.New(assess.Policy{}, nil, options())
	if err != nil {
		t.Fatal(err)
	}
	rep, err := in.RunWitnessed(t.Context(), wireless.NewIndex(s), nil)
	if err != nil {
		t.Fatal(err)
	}
	return rep.Controllers[0]
}

func TestWitnessedTimeWindowsAreRuleLocal(t *testing.T) {
	t.Parallel()
	s := rfSnapshot()
	s.AccessPoints.ObservedAt = s.CollectedAt.Add(-15 * time.Minute)
	s.Configuration.ObservedAt = s.CollectedAt.Add(15 * time.Minute)
	atLimit := witnessed(t, s)
	if got := ruleOutcome(t, atLimit, health.RuleStickyClients); got.State != assess.RuleRan || got.Findings == 0 {
		t.Fatalf("rejected the inclusive 30-minute boundary: %+v", got)
	}

	// Both tables are within 30 minutes of clients but not of each other.
	s.Configuration.ObservedAt = s.Configuration.ObservedAt.Add(time.Nanosecond)
	r := witnessed(t, s)
	for _, id := range []assess.RuleID{health.RuleStickyClients, health.RulePolicyConflict, health.RuleBandImbalance} {
		got := ruleOutcome(t, r, id)
		if got.State != assess.RuleSkipped || got.Reason != assess.ReasonInsufficientEvidence ||
			!slices.Equal(got.Missing, []evidence.Dimension{"observation_time_mismatch"}) || got.Findings != 0 ||
			slices.ContainsFunc(r.Assessment.Findings, func(f assess.Finding) bool { return f.Rule == id }) || r.Unobserved(id) {
			t.Errorf("%s: misaligned measurements affected results: %+v", id, got)
		}
	}
	for _, id := range []assess.RuleID{health.RuleCoverageHole, health.RulePoorQualityShare, health.RuleCochannel} {
		if got := ruleOutcome(t, r, id); got.State != assess.RuleRan {
			t.Errorf("unrelated configuration suppressed %s: %+v", id, got)
		}
	}
	s.AccessPoints.ObservedAt = time.Time{}
	r = witnessed(t, s)
	if ruleOutcome(t, r, health.RulePoorQualityShare).State != assess.RuleSkipped ||
		ruleOutcome(t, r, health.RuleRadioBusy).State != assess.RuleRan {
		t.Error("a missing timestamp must block a join only")
	}
	s.AccessPoints.Status = evidence.StatusPartial
	if got := ruleOutcome(t, witnessed(t, s), health.RuleCoverageHole); got.State != assess.RuleSkipped ||
		!slices.Equal(got.Missing, []evidence.Dimension{wireless.DimensionAccessPoints}) {
		t.Errorf("changed normal coverage failure: %+v", got)
	}
}

func TestWitnessedSupplementalTables(t *testing.T) {
	t.Parallel()
	s := snapshot()
	// This test isolates the optional BSS clock from missing configuration.
	s.Clients.Facts[0].SSID = "Old"
	s.Clients.Facts[0].AKM = "psk"
	s.Dot1X = complete[wireless.AuthSession](wireless.DimensionDot1X)
	s.MAC = complete[wireless.AuthSession](wireless.DimensionMAC)
	if ruleOutcome(t, witnessed(t, s), health.RuleClientNoSession).State != assess.RuleRan {
		t.Fatal("missing optional BSS table blocked the check")
	}
	s.BSS = complete(wireless.DimensionBSS, wireless.BSS{APName: "AP-1", RadioID: 1})
	s.BSS.ObservedAt = s.CollectedAt.Add(-time.Hour)
	s.Conflicts.ObservedAt = s.CollectedAt.Add(time.Hour)
	r := witnessed(t, s)
	for _, id := range []assess.RuleID{health.RuleClientNoSession, health.RuleRecentConflicts} {
		if got := ruleOutcome(t, r, id); got.State != assess.RuleSkipped || !slices.Contains(got.Missing, "observation_time_mismatch") {
			t.Errorf("%s used a stale supplemental table: %+v", id, got)
		}
	}
	s.Configuration = evidence.NotRequested[wireless.Configuration](wireless.DimensionConfiguration)
	if got := ruleOutcome(t, witnessed(t, s), health.RuleRecentConflicts); got.State != assess.RuleRan {
		t.Fatalf("configuration became mandatory: %+v", got)
	}
}

func TestUnobservedRequiresEligibleObjects(t *testing.T) {
	t.Parallel()
	s := snapshot()
	s.Capacity.LicensesRemainingUnknown = true
	s.AccessPoints.Facts[0].EchoLossUnknown = true
	s.AccessPoints.Facts[0].Radios[1].Up = true
	r := witnessed(t, s)
	for _, id := range []assess.RuleID{health.RuleLicenseLow, health.RuleAPEchoLoss, health.RuleCoverageHole} {
		if !r.Unobserved(id) {
			t.Errorf("%s: no sample must not count as passing", id)
		}
	}
	for _, id := range []assess.RuleID{health.RuleClientNoSession, health.RuleAPNotRunning, health.RuleRadioDown, health.RuleDuplicateMAC} {
		if r.Unobserved(id) {
			t.Errorf("%s: failure, skip or aggregate was misclassified", id)
		}
	}
	s.Capacity.LicensesRemainingUnknown = false
	for _, remaining := range []int{0, 8} {
		s.Capacity.LicensesRemaining = remaining
		if witnessed(t, s).Unobserved(health.RuleLicenseLow) {
			t.Errorf("measured remaining licenses %d treated as unknown", remaining)
		}
	}
}

func TestTimeGatesApplyOnlyToWitnessedRuns(t *testing.T) {
	t.Parallel()
	in, err := health.New(assess.Policy{}, nil, options())
	if err != nil {
		t.Fatal(err)
	}
	s := rfSnapshot()
	s.Configuration.ObservedAt = s.CollectedAt.Add(-time.Hour)
	ix := wireless.NewIndex(s)
	for _, collected := range []bool{false, true} {
		var report health.Report
		if collected {
			report, err = in.RunCollected(t.Context(), ix)
		} else {
			report, err = in.Run(t.Context(), ix, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := ruleOutcome(t, report.Controllers[0], health.RulePolicyConflict); got.State != assess.RuleRan || got.Findings == 0 {
			t.Errorf("changed ordinary inspection: %+v", got)
		}
		found := false
		for _, issue := range report.Issues(ix, nil) {
			if issue.Rule == health.RulePolicyConflict {
				found = true
				if issue.Priority != health.PriorityVerify || !issue.Occurrences[0].TimeMismatch {
					t.Errorf("unverified policy comparison: %+v", issue)
				}
			}
		}
		if !found {
			t.Fatal("lost original policy finding")
		}
	}
}
