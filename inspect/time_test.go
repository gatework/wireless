package inspect

import (
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestRuleFilterPreservesTimeAndDeviceLocation(t *testing.T) {
	t.Parallel()
	for _, useConfig := range []bool{true, false} {
		r := clockReader(t, useConfig)
		q := Query{CollectionID: "clock"}
		page, err := r.Risks(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []assess.RuleID{health.RuleRadioBusy, health.RuleRecentConflicts} {
			q.Rule = string(id)
			selected, err := r.Risks(t.Context(), q)
			if err != nil || len(selected.Rows) != 1 || len(selected.Gaps) > 0 {
				t.Fatalf("config=%t rule=%s: %+v %v", useConfig, id, selected, err)
			}
			row := selected.Rows[0]
			if !slices.ContainsFunc(page.Rows, func(f Finding) bool {
				return f.Rule == row.Rule && f.Object == row.Object && slices.Equal(f.EvidenceRefs, row.EvidenceRefs)
			}) {
				t.Fatalf("filter changed rule evidence: %s", id)
			}
			if useConfig && id == health.RuleRecentConflicts && len(row.EvidenceRefs) != 2 {
				t.Fatal("missing device timezone evidence")
			}
		}
		if !slices.Contains(page.Gaps, "not_assessed_"+string(health.RuleCoverageHole)) {
			t.Fatal("joined misaligned client and AP observations")
		}
	}
}

func clockReader(t *testing.T, useConfig bool) *Reader {
	t.Helper()
	root := t.TempDir()
	raw := func(file string) string {
		t.Helper()
		body, err := os.ReadFile("../vendors/h3c/testdata/" + file + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	at := time.Date(2025, 12, 30, 2, 0, 0, 0, time.UTC)
	d := device.Device{ID: "ac", Platform: h3c.Platform, Mgmt: netip.MustParseAddr("192.0.2.1")}
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
		{Command: h3c.CommandClients, Raw: raw("clients"), RecordedAt: at.Add(-time.Hour)},
		{Command: h3c.CommandAccessPoints, Raw: raw("aps"), RecordedAt: at},
		{Command: h3c.CommandConflicts, Raw: raw("conflicts"), RecordedAt: at},
	}}
	loc := time.FixedZone("UTC+08", 8*3600)
	dims := []evidence.Dimension{clients, aps, wireless.DimensionConflicts}
	if useConfig {
		c.Outputs = append(c.Outputs, capture.Output{Command: h3c.CommandConfiguration, Raw: raw("config"), RecordedAt: at})
		dims = append(dims, wireless.DimensionConfiguration)
		loc = time.UTC
	}
	receipt := ops.Receipt(d, h3c.New(h3c.Options{Location: loc}), dims, c, cache.SourceCollected, nil)
	batch := environment.Collection{Module: "wireless", ID: "clock", Started: at.Add(-time.Hour), Finished: at, Devices: []environment.Member{{Device: d, Capture: c, Receipt: receipt}}}
	if err := environment.Publish(t.Context(), root, "lab", batch); err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	in, err := health.New(assess.Policy{}, nil, health.Options{Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()})
	if err != nil {
		t.Fatal(err)
	}
	return &Reader{Path: path, Environment: "lab", Location: loc, Inspector: in, Devices: []device.Device{d}}
}

func TestMixedRuleRetainsCoverageGap(t *testing.T) {
	t.Parallel()
	report := health.ControllerReport{Assessment: assess.Assessment{
		Rules: []assess.RuleOutcome{
			{Rule: health.RuleRadioBusy, State: assess.RuleRan, Findings: 1, Missing: []evidence.Dimension{wireless.DimensionAccessPoints}},
			{Rule: health.RuleRecentConflicts, State: assess.RuleRan, Findings: 1},
		},
	}}
	var page Page[Finding]
	ruleGaps(&page, "", report, nil)
	if !slices.Equal(page.Gaps, []string{"not_assessed_" + string(health.RuleRadioBusy)}) {
		t.Fatalf("coverage with valid findings: %v", page.Gaps)
	}
	page = Page[Finding]{}
	ruleGaps(&page, string(health.RuleRecentConflicts), report, nil)
	if len(page.Gaps) != 0 {
		t.Fatalf("unrelated rule inherited a gap: %v", page.Gaps)
	}
}
