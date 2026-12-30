package cli

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/conflict"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/workflow"
)

func TestShiftRuleLabelsAndCoverage(t *testing.T) {
	t.Parallel()
	catalog, err := health.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range catalog.IDs() {
		r := shiftRules[id]
		if r.focus == "" || r.check == "" || r.title == "" {
			t.Errorf("missing next step for %s", id)
		}
	}
	row := health.ControllerReport{Assessment: assess.Assessment{Rules: []assess.RuleOutcome{
		{Rule: health.RulePingPong, State: assess.RuleSkipped, Missing: []evidence.Dimension{health.DimensionRoaming}},
		{Rule: health.RuleLicenseLow, State: assess.RuleDisabled},
	}}}
	s := summarizeHealth(health.Report{Controllers: []health.ControllerReport{row}})
	if s.incomplete || s.disabled != 1 || s.optional != 1 || s.ran != 0 || s.skipped != 1 {
		t.Fatalf("%+v", s)
	}
	row.Assessment.Rules = append(row.Assessment.Rules, assess.RuleOutcome{Rule: health.RuleRadioBusy, State: assess.RuleRan, Missing: []evidence.Dimension{wireless.DimensionAccessPoints}})
	s = summarizeHealth(health.Report{Controllers: []health.ControllerReport{row}})
	if !s.incomplete || s.partial != 1 || s.ran != 1 || len(s.gaps) != 2 {
		t.Fatalf("%+v", s)
	}
}

func TestShiftPreferRoleConflict(t *testing.T) {
	t.Parallel()
	m, _ := wireless.ParseMAC("0200-5e20-0001")
	m2, _ := wireless.ParseMAC("0200-5e20-0002")
	at := time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)
	snapshot := func(host string, role wireless.TunnelRole) *wireless.Snapshot {
		s := wireless.NewSnapshot(wireless.Controller{Host: host}, at)
		s.AccessPoints.Status, s.AccessPoints.ObservedAt = evidence.StatusComplete, at
		s.AccessPoints.Facts = []wireless.AccessPoint{
			{MAC: m, Name: "A", Serial: "SN0001", State: wireless.APRun, TunnelRole: role},
			{MAC: m2, Name: "Z", Serial: "SN0002", State: wireless.APRun, TunnelRole: wireless.TunnelMaster},
		}
		return s
	}
	ix := wireless.NewIndex(snapshot("192.0.2.1", wireless.TunnelMaster), snapshot("192.0.2.2", wireless.TunnelBackup)).ServiceView(nil)
	var out bytes.Buffer
	a := app{env: Env{Stdout: &out}}
	a.showRoles(ix, healthView{detail: true, limit: 1, focus: "redundancy"})
	if !strings.Contains(out.String(), "同角色待核实 master  192.0.2.1 / 192.0.2.2  Z") || !strings.Contains(out.String(), "已显示 1/2") {
		t.Fatal(out.String())
	}
}

func TestShiftAddressJoinAndMeasurementBounds(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 12, 11, 0, 0, 0, time.UTC)
	g := conflict.Group{Controller: wireless.Controller{Host: "192.0.2.10"}, IP: netip.MustParseAddr("198.51.100.20"), Latest: at}
	s := wireless.NewSnapshot(g.Controller, at)
	s.Clients.Status, s.Clients.ObservedAt, s.Conflicts.ObservedAt = evidence.StatusComplete, at, at
	for _, raw := range []string{"0200-5e10-0001", "0200-5e10-0002"} {
		m, _ := wireless.ParseMAC(raw)
		s.Clients.Facts = append(s.Clients.Facts, wireless.Client{MAC: m, IPv4: g.IP})
	}
	key := conflictKey{g.Controller.Host, g.IP}
	if got := addressOwners(wireless.NewIndex(s), []conflict.Group{g})[key]; got != accessMultiple {
		t.Fatal(got)
	}
	s.Clients.ObservedAt = at.Add(31 * time.Minute)
	if got := addressOwners(wireless.NewIndex(s), []conflict.Group{g})[key]; got != accessUnknown {
		t.Fatal(got)
	}
	s.AccessPoints.Status = evidence.StatusComplete
	s.AccessPoints.Facts = []wireless.AccessPoint{{Name: "unit", State: wireless.APRun, Radios: []wireless.Radio{
		{ID: 1, Up: true, Channel: 36, Usage: 0, NoiseFloor: -88},
		{ID: 2, Up: true, Channel: 36, UsageUnknown: true, NoiseFloor: 0},
	}}}
	c, _ := channelPlan(wireless.NewIndex(s), wireless.BandUnset)
	if len(c) != 1 || c[0].usageSamples != 1 || c[0].noiseSamples != 1 || sampleRatio(0, c[0].usageSamples) != "0/1" || sampleRatio(0, 0) != "-" {
		t.Fatalf("bad sample counts %+v", c)
	}
}

func TestShiftStatusSeparatesFallbackAndExpiry(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 12, 11, 0, 0, 0, time.UTC)
	s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.2"}, now)
	s.Clients.Status = evidence.StatusComplete
	d := wireless.DimensionClients
	row := workflow.ControllerFreshness{Evidence: []workflow.DimensionEvidence{{Dimension: d, Fallback: true, Status: evidence.StatusFailed}}}
	g := evidenceGap{dim: d, at: now.Add(-7 * 24 * time.Hour)}
	g.describe(s, row, false, now, workflow.DefaultPolicy().Cache())
	if g.staleOnly || !strings.Contains(g.reason, statusExpired) || !strings.Contains(g.reason, statusFallback) || !strings.Contains(g.reason, "失败") {
		t.Fatal(g)
	}
}

func TestShiftEvidenceGuidance(t *testing.T) {
	t.Parallel()
	s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, time.Time{})
	s.AccessPoints.Status = evidence.StatusComplete
	ix := wireless.NewIndex(s)
	gap := ruleGap{controller: s.Controller, outcome: assess.RuleOutcome{Rule: health.RuleRadioBusy, State: assess.RuleSkipped, Missing: []evidence.Dimension{wireless.DimensionAccessPoints}}}
	if got := gap.text(ix); !strings.Contains(got, msgEvidenceRadio) || strings.Contains(got, msgEvidenceTable) {
		t.Fatalf("mistook a measurement gap for a missing table: %s", got)
	}
	gap.outcome.Rule, gap.outcome.Missing = health.RuleClientNoSession, []evidence.Dimension{wireless.DimensionClients}
	if got := gap.text(ix); !strings.Contains(got, msgEvidenceTable) {
		t.Fatalf("missing client table: %s", got)
	}
	gap.clock = true
	if got := gap.text(ix); !strings.Contains(got, msgEvidenceClock) || !strings.Contains(got, msgEvidenceTable) {
		t.Fatalf("simultaneous gaps: %s", got)
	}

	var out bytes.Buffer
	a := app{env: Env{Stdout: &out}}
	report := health.Report{CollectionID: "lab", Controllers: []health.ControllerReport{{Controller: s.Controller, Assessment: assess.Assessment{Rules: []assess.RuleOutcome{{Rule: health.RuleAPNotRunning, State: assess.RuleRan}}}}}}
	err := a.finishHealth(t.Context(), ix, report, healthView{focus: "evidence"}, true)
	if !errors.Is(err, errIncomplete) || !strings.Contains(out.String(), msgBaselinePartial) || strings.Contains(out.String(), msgEvidenceClean) {
		t.Fatalf("reused baseline: %v %s", err, out.String())
	}
}
