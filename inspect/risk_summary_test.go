package inspect

import (
	"slices"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless/health"
)

func TestRiskConfirmationUsesFixedScope(t *testing.T) {
	t.Parallel()
	r := stationSamples(t, 0, tunnelSample(t, "Master"), tunnelSample(t, "Backup"))
	in, err := health.New(assess.Policy{}, nil, health.Options{Quality: r.Models.Quality, Roaming: r.Models.Roaming})
	if err != nil {
		t.Fatal(err)
	}
	r.Inspector = in
	q := Query{CollectionID: "stations", Rule: string(health.RuleAPNotRunning), Severity: "high", Limit: 1}
	page, err := r.Risks(t.Context(), q)
	if err != nil || page.Total != 2 || len(page.Rows) != 1 || page.Rows[0].Confirmation != ConfirmationNeedsVerification {
		t.Fatalf("idle AP is not evidence of an outage: %+v %v", page, err)
	}
	groups, err := r.RiskSummary(t.Context(), q)
	want := RiskGroup{Rule: q.Rule, Severity: q.Severity, Confirmation: ConfirmationNeedsVerification, Count: 2, PolicyID: in.PolicyID(health.RuleAPNotRunning)}
	if err != nil || groups.Total != 1 || !slices.Equal(groups.Rows, []RiskGroup{want}) ||
		!slices.Equal(page.Observations, groups.Observations) || !slices.Equal(page.Gaps, groups.Gaps) {
		t.Fatalf("grouping truncated the original observations: %+v %v", groups, err)
	}
	q.Confirmation = ConfirmationObserved
	page, err = r.Risks(t.Context(), q)
	if err != nil || page.Total != 0 || len(page.Rows) != 0 || page.Scope.Confirmation != q.Confirmation {
		t.Fatalf("unexpected confirmed outage: %+v %v", page, err)
	}
	q.Confirmation = ConfirmationNeedsVerification
	q.APKey = APKey(cache.DeviceKey(r.Devices[0], ""), "AP-2F-01")
	groups, err = r.RiskSummary(t.Context(), q)
	if err != nil || groups.Total != 1 || len(groups.Rows) != 1 || groups.Rows[0].Count != 1 || groups.Scope.APKey != q.APKey {
		t.Fatalf("AP scope lost: %+v %v", groups, err)
	}
	q.APKey = ""
	r.Authorize = func(d device.Device) bool { return d.ID == "ac1" }
	groups, err = r.RiskSummary(t.Context(), q)
	if err != nil || groups.Scope.Devices != 1 || len(groups.Rows) != 1 || groups.Rows[0].Count != 1 || len(groups.Observations) != 1 {
		t.Fatalf("authorization not applied before grouping: %+v %v", groups, err)
	}
}

func TestRiskSummaryPaginatesGroups(t *testing.T) {
	t.Parallel()
	r := clockReader(t, true)
	q := Query{CollectionID: "clock", Limit: 100}
	list, err := r.Risks(t.Context(), q)
	if err != nil || len(list.Rows) != list.Total || len(list.Gaps) == 0 {
		t.Fatalf("expected a complete page with partial evidence: %+v %v", list, err)
	}
	q.Limit = 1
	sum := 0
	seen := make(map[string]bool)
	for {
		page, err := r.RiskSummary(t.Context(), q)
		if err != nil || page.Total < 2 || len(page.Rows) != 1 || !slices.Equal(page.Gaps, list.Gaps) || !slices.Equal(page.Observations, list.Observations) {
			t.Fatalf("inconsistent summary evidence: %+v %v", page, err)
		}
		g := page.Rows[0]
		if seen[g.Rule] || !evidence.Digest(g.PolicyID).Valid() {
			t.Fatalf("repeated group or missing policy: %+v", g)
		}
		seen[g.Rule] = true
		sum += g.Count
		if page.NextOffset == 0 {
			break
		}
		q.Offset = page.NextOffset
	}
	if sum != list.Total {
		t.Fatalf("group counts %d do not match list total %d", sum, list.Total)
	}
	q = Query{CollectionID: "clock", Rule: string(health.RuleRadioBusy), Confirmation: ConfirmationObserved}
	groups, err := r.RiskSummary(t.Context(), q)
	if err != nil || groups.Total != 1 || len(groups.Rows) != 1 || groups.Rows[0].Confirmation != ConfirmationObserved {
		t.Fatalf("measured radio evidence lost: %+v %v", groups, err)
	}
}

func TestRiskSummaryKeepsPoliciesSeparate(t *testing.T) {
	t.Parallel()
	k := riskKey{rule: health.RuleRadioBusy, severity: assess.SeverityMedium, confirmation: ConfirmationObserved,
		policy: string(evidence.DigestString("first"))}
	other := k
	other.policy = string(evidence.DigestString("second"))
	groups := riskGroups{k: 3, other: 2}
	got := groups.page(Page[Finding]{Limit: 100})
	if got.Total != 2 || len(got.Rows) != 2 || got.Rows[0].Count+got.Rows[1].Count != 5 || got.Rows[0].PolicyID >= got.Rows[1].PolicyID {
		t.Fatalf("policies merged or unstable: %+v", got)
	}
}
