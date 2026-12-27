package health_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/roam"
)

func TestHistoryCoveragePerController(t *testing.T) {
	t.Parallel()
	s1, s2 := rfSnapshot(), rfSnapshot()
	s2.Controller.Host = "198.51.100.2"
	in, _ := health.New(assess.Policy{}, nil, options())
	tracks := []roam.Track{{Host: s1.Controller.Host, Sightings: 3}, {Host: s2.Controller.Host, Sightings: 3, Insufficient: true}}
	report, err := in.Run(t.Context(), wireless.NewIndex(s1, s2), tracks)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range report.Controllers {
		seen := false
		for _, o := range r.Assessment.Rules {
			if o.Rule != health.RulePingPong {
				continue
			}
			seen = true
			if (o.State == assess.RuleRan) != (i == 0) {
				t.Errorf("controller %d = %v", i, o.State)
			}
		}
		if !seen {
			t.Fatal("rule absent")
		}
	}
}

func TestUnknownMeasurementsAndArea(t *testing.T) {
	t.Parallel()
	s := rfSnapshot()
	for i := range s.Clients.Facts {
		if i >= 5 {
			s.Clients.Facts[i].RSSI = 0
		}
	}
	opts := options()
	opts.Roaming.AreaPattern = `^(AP-\d+)`
	in, _ := health.New(assess.Policy{}, nil, opts)
	rep, err := in.Run(t.Context(), wireless.NewIndex(s), nil)
	if err != nil {
		t.Fatal(err)
	}
	found := map[assess.RuleID]bool{}
	for _, f := range rep.Findings() {
		found[f.Rule] = true
	}
	if found[health.RuleStickyClients] || !found[health.RuleCoverageHole] || !found[health.RulePoorQualityShare] {
		t.Errorf("area-specific findings = %v", found)
	}
}

func TestConflictTimeUsesObservedDimension(t *testing.T) {
	t.Parallel()
	s := snapshot()
	s.Conflicts.ObservedAt = s.CollectedAt
	s.CollectedAt = s.CollectedAt.Add(30 * 24 * time.Hour)
	in, _ := health.New(assess.Policy{}, nil, options())
	rep, err := in.Run(t.Context(), wireless.NewIndex(s), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings() {
		if f.Rule == health.RuleRecentConflicts {
			return
		}
	}
	t.Fatal("unrelated observation aged out the conflict")
}

func TestIncompleteSubjectsDoNotEstablishFailureOrRecovery(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		rule assess.RuleID
		edit func(*wireless.Snapshot)
	}{
		{"radio inventory missing", health.RuleRadioDown, func(s *wireless.Snapshot) {
			s.AccessPoints.Facts[0].Radios = nil
		}},
		{"no radio utilization samples", health.RuleRadioBusy, func(s *wireless.Snapshot) {
			s.AccessPoints.Facts[0].Radios = nil
		}},
		{"unknown echo losses", health.RuleAPEchoLoss, func(s *wireless.Snapshot) {
			s.AccessPoints.Facts[0].LostEchoesUnknown = true
		}},
		{"radio state missing", health.RuleRadioDown, func(s *wireless.Snapshot) {
			s.AccessPoints.Facts[0].Radios[1].StateUnknown = true
		}},
		{"license remaining missing", health.RuleLicenseLow, func(s *wireless.Snapshot) {
			s.Capacity.LicensesRemainingUnknown = true
			s.Capacity.LicensesRemaining = 0
		}},
		{"AP state missing", health.RuleAPNotRunning, func(s *wireless.Snapshot) {
			s.AccessPoints.Facts = s.AccessPoints.Facts[:1]
			s.AccessPoints.Facts[0].State = ""
		}},
		{"same AP name reused", health.RuleAPNotRunning, func(s *wireless.Snapshot) {
			s.AccessPoints.Facts[1].Name = s.AccessPoints.Facts[0].Name
			s.AccessPoints.Facts[1].Serial = "other"
		}},
		{"duplicate station identity", health.RuleClientNoIPv4, func(s *wireless.Snapshot) {
			c := s.Clients.Facts[0]
			c.IPv4State = wireless.AddressUnknown
			s.Clients.Facts = append(s.Clients.Facts, c)
		}},
		{"future conflict", health.RuleRecentConflicts, func(s *wireless.Snapshot) {
			s.Conflicts.Facts[0].At = s.CollectedAt.Add(time.Hour)
		}},
		{"undated conflict", health.RuleRecentConflicts, func(s *wireless.Snapshot) {
			s.Conflicts.Facts[0].At = time.Time{}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := snapshot()
			tc.edit(s)
			in, err := health.New(assess.Policy{}, nil, options())
			if err != nil {
				t.Fatal(err)
			}
			rep, err := in.RunCollected(t.Context(), wireless.NewIndex(s))
			if err != nil {
				t.Fatal(err)
			}
			for _, out := range rep.Controllers[0].Assessment.Rules {
				if out.Rule == tc.rule && (out.State != assess.RuleSkipped || out.Reason != assess.ReasonInsufficientEvidence) {
					t.Errorf("missing evidence counted as a completed assessment: %+v", out)
				}
			}
			for _, f := range rep.Findings() {
				if f.Rule == tc.rule {
					t.Fatalf("unsupported finding: %+v", f)
				}
			}
			rows := in.Outcomes(rep.Controllers[0], assess.Observation{Rule: string(tc.rule), Status: "pass"})
			if len(rows) != 1 || rows[0].Status != "unobserved" {
				t.Errorf("unsupported recovery: %+v", rows)
			}
		})
	}
}

func TestSupportedConflictSurvivesAnotherInvalidEvent(t *testing.T) {
	t.Parallel()
	s := snapshot()
	bad := s.Conflicts.Facts[0]
	bad.At = s.CollectedAt.Add(time.Hour)
	s.Conflicts.Facts = append(s.Conflicts.Facts, bad)
	in, err := health.New(assess.Policy{}, nil, options())
	if err != nil {
		t.Fatal(err)
	}
	rep, err := in.RunCollected(t.Context(), wireless.NewIndex(s))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range rep.Controllers[0].Assessment.Rules {
		if o.Rule != health.RuleRecentConflicts {
			continue
		}
		if o.State != assess.RuleRan || o.Findings != 1 || len(o.Missing) != 1 || o.Missing[0] != wireless.DimensionConflicts {
			t.Errorf("mixed evidence: %+v", o)
		}
		rows := in.Outcomes(rep.Controllers[0], assess.Observation{Rule: string(o.Rule), Status: "pass"})
		if len(rows) != 1 || rows[0].Status != "fail" {
			t.Errorf("valid evidence dropped: %+v", rows)
		}
		return
	}
	t.Fatal("conflict rule missing")
}
