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
