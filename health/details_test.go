package health_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/roam"
)

func measuredFinding(t *testing.T, r health.ControllerReport, id assess.RuleID, key string, count, total int) assess.Finding {
	t.Helper()
	for _, f := range r.Assessment.Findings {
		if f.Rule != id || f.Subject.Key() != key {
			continue
		}
		c, n, ok := r.Counts(f)
		if !ok || c != count || n != total {
			t.Fatalf("%s %q counts=(%d,%d,%v), want (%d,%d,true)", id, key, c, n, ok, count, total)
		}
		return f
	}
	t.Fatalf("missing %s %q", id, key)
	return assess.Finding{}
}

func TestPolicyConflictAffectedAPs(t *testing.T) {
	t.Parallel()
	s := rfSnapshot()
	// AP-0 has two radios subject to the same sticky-loop setting.
	// AP-4 has its own model and cannot inherit this setting.
	cfg, _ := s.Config()
	cfg.Groups["G"].Models["M"][2] = cfg.Groups["G"].Models["M"][1]
	s.AccessPoints.Facts[4].Model = "other"
	s.AccessPoints.Facts[1].Radios[1].Bandwidth = "40MHz"
	s.AccessPoints.Facts[2].Radios[1].StateUnknown = true
	r := witnessed(t, s)
	for _, tc := range []struct {
		code roam.PolicyCode
		want []string
	}{
		{roam.PolicyStickyLoop, []string{"AP-0", "AP-1", "AP-2", "AP-3"}},
		{roam.PolicyWide24, []string{"AP-1"}},
		{roam.PolicyPower24Above5, []string{"AP-0", "AP-1", "AP-3", "AP-4"}},
	} {
		f := measuredFinding(t, r, health.RulePolicyConflict, string(tc.code), len(tc.want), 0)
		affected := r.Affected(f)
		var got []string
		for _, sub := range affected {
			parts := sub.Parts()
			if len(parts) != 3 || parts[1].Kind != "ap" || parts[2].Kind != "policy" || sub.Key() != string(tc.code) {
				t.Fatal("policy detail lost its AP or policy identity")
			}
			got = append(got, parts[1].Key)
		}
		if !slices.Equal(got, tc.want) {
			t.Fatalf("%s APs=%v, want %v", tc.code, got, tc.want)
		}
		affected[0] = assess.Subject{}
		if r.Affected(f)[0].Key() != string(tc.code) {
			t.Fatal("caller mutation changed the report")
		}
	}
}

func TestWitnessedFindingCounts(t *testing.T) {
	t.Parallel()
	s := rfSnapshot()
	// Only five RSSI samples contribute to quality and coverage. The
	// other seven associations still count towards the band ratio.
	for i := range s.Clients.Facts {
		if i >= 5 {
			s.Clients.Facts[i].RSSI = 0
		}
		if i >= 9 {
			s.Clients.Facts[i].RadioID = 1
			s.Clients.Facts[i].Channel = 36
		}
	}
	s.AccessPoints.Facts[4].Radios[0].Channel = 40
	s.AccessPoints.Facts[4].Radios[1].Channel = 6
	r := witnessed(t, s)
	measuredFinding(t, r, health.RuleStickyClients, "AP-0", 3, 0)
	measuredFinding(t, r, health.RulePoorQualityShare, "AP-0", 3, 5)
	measuredFinding(t, r, health.RuleBandImbalance, "AP-0", 9, 12)
	measuredFinding(t, r, health.RuleCochannel, wireless.Band5G.String(), 4, 5)
	measuredFinding(t, r, health.RuleCochannel, wireless.Band2G4.String(), 4, 0)
	s.AccessPoints.Facts = s.AccessPoints.Facts[:1]
	r = witnessed(t, s)
	measuredFinding(t, r, health.RuleCoverageHole, "AP-0", 3, 5)
}

func TestWitnessedConflictAndRadioCounts(t *testing.T) {
	t.Parallel()
	s := snapshot()
	c := s.Conflicts.Facts[0]
	s.Conflicts.Facts = append(s.Conflicts.Facts, c,
		wireless.IPConflict{IP: netip.MustParseAddr("192.0.2.2"), At: s.CollectedAt.Add(-time.Hour)},
		wireless.IPConflict{IP: netip.MustParseAddr("192.0.2.3"), At: s.CollectedAt.Add(-8 * 24 * time.Hour)})
	ap := &s.AccessPoints.Facts[0]
	ap.Radios = append(ap.Radios, wireless.Radio{ID: 3, Up: false, Channel: 6}, wireless.NewRadio(4))
	s.AccessPoints.Facts[1].Radios = []wireless.Radio{{ID: 1, Up: false, Channel: 6}}
	r := witnessed(t, s)
	measuredFinding(t, r, health.RuleRecentConflicts, s.Controller.Label(), 2, 0)
	f := measuredFinding(t, r, health.RuleRadioDown, wireless.Band2G4.String(), 2, 0)
	var got []string
	for _, sub := range r.Affected(f) {
		got = append(got, sub.ObjectKey("controller"))
	}
	if !slices.Equal(got, []string{"ap:AP-1/radio:2", "ap:AP-1/radio:3"}) {
		t.Fatalf("wrong down radio subjects: %v", got)
	}
	in, err := health.New(assess.Policy{}, nil, options())
	if err != nil {
		t.Fatal(err)
	}
	old, err := in.RunCollected(t.Context(), wireless.NewIndex(s))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range old.Findings() {
		if _, _, ok := old.Controllers[0].Counts(f); ok || len(old.Controllers[0].Affected(f)) != 0 {
			t.Fatal("historical objects should not gain drill-down data")
		}
	}
}

func TestAPCoverageDistinguishesPartialFromIneligible(t *testing.T) {
	t.Parallel()
	s := rfSnapshot()
	aps := s.AccessPoints.Facts
	aps[1].Radios[1].UsageUnknown = true
	aps[2].Radios[1] = wireless.NewRadio(2)
	aps[3].Radios = aps[3].Radios[:1]
	aps[4].State = wireless.APIdle
	aps[4].Radios[0].Up, aps[4].Radios[1].Up = false, false
	r := witnessed(t, s)
	for _, tc := range []struct {
		id    assess.RuleID
		index int
		gap   string
	}{
		{health.RuleRadioBusy, 0, ""},
		{health.RuleRadioBusy, 1, "not_assessed"},
		{health.RuleRadioDown, 1, ""},
		{health.RuleRadioBusy, 2, "not_assessed"},
		{health.RuleRadioDown, 2, "not_assessed"},
		{health.RuleBandImbalance, 0, ""},
		{health.RuleBandImbalance, 1, "not_assessed"},
		{health.RuleBandImbalance, 2, "not_assessed"},
		{health.RuleBandImbalance, 3, "not_applicable"},
		{health.RuleRadioBusy, 4, "not_applicable"},
		{health.RuleRadioDown, 4, "not_applicable"},
	} {
		ap := &aps[tc.index]
		if got := r.APCoverage(tc.id, ap); got != tc.gap {
			t.Errorf("%s on %s gap=%q, want %q", tc.id, ap.Name, got, tc.gap)
		}
	}
}
