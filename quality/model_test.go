package quality_test

import (
	"math"
	"testing"

	"github.com/gatework/wireless/quality"
)

func TestDeterministicBoundaryAndMissingLoad(t *testing.T) {
	t.Parallel()
	p := quality.DefaultProfile()
	// (45*0.4 + 90*0.2 + 56.5*0.1)/0.7 = 59.5, at the Good boundary.
	for range 100 {
		s := p.Assess(quality.Input{RSSI: 20, UsageKnown: true, Usage: 40, Clients: 39})
		if s.Total != 60 || s.Grade != quality.GradeGood {
			t.Fatalf("score = %+v", s)
		}
	}
	if s := p.Assess(quality.Input{RSSI: 42, UsageKnown: true, Usage: 90}); s.Cause != quality.CauseBusy {
		t.Errorf("unknown load = %+v", s)
	}
}

func TestRejectInvalidProfiles(t *testing.T) {
	t.Parallel()
	for _, edit := range []func(*quality.Profile){
		func(p *quality.Profile) { p.Poor = math.NaN() },
		func(p *quality.Profile) { p.Airtime[0].Value = math.NaN() },
		func(p *quality.Profile) { p.Load[1].Score = math.Inf(1) },
		func(p *quality.Profile) { p.Weights[quality.FactorSignal] = math.Inf(1) },
		func(p *quality.Profile) { p.Slack[quality.FactorNoise] = math.NaN() },
		func(p *quality.Profile) { p.Excellent = 101 },
		func(p *quality.Profile) { p.Weights["typo"] = 1 },
	} {
		p := quality.DefaultProfile()
		edit(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("accepted invalid profile %+v", p)
		}
	}
}
