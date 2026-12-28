package health_test

import (
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/roam"
)

func TestPolicyConflictRequiresActiveRadios(t *testing.T) {
	t.Parallel()
	s := rfSnapshot()
	ap := &s.AccessPoints.Facts[0]
	ap.State = wireless.APIdle
	for i := 1; i < len(s.AccessPoints.Facts); i++ {
		s.AccessPoints.Facts[i].Radios[0].AdministrativeOnly = true
	}
	r := witnessed(t, s)
	got := ruleOutcome(t, r, health.RulePolicyConflict)
	if got.State != assess.RuleSkipped || got.Findings != 0 || r.APCoverage(health.RulePolicyConflict, ap) != "not_applicable" ||
		r.APCoverage(health.RulePolicyConflict, &s.AccessPoints.Facts[1]) != "not_assessed" {
		t.Fatalf("unverified operational states produced policy outcome: %+v", got)
	}
}

func TestStickyPolicyEvidence(t *testing.T) {
	t.Parallel()
	s := rfSnapshot()
	cfg, _ := s.Config()
	cfg.Groups["G"].Models["M"][2] = wireless.RadioPolicy{AntiSticky: true, AntiStickyRSSI: 45}
	c := &s.Clients.Facts[3]
	ap := &s.AccessPoints.Facts[0]
	v := wireless.ClientView{Client: c, AP: ap, Config: cfg, Radio: &ap.Radios[1]}
	p := roam.DefaultParams()
	if st := p.Neighbourhood(s).Sticky(&v); !st.Suspected || st.Threshold != 45 {
		t.Fatalf("valid policy lost: %+v", st)
	}
	ap.Radios[1].AdministrativeOnly = true
	c.RSSI = 10
	if st := p.Neighbourhood(s).Sticky(&v); st.Suspected {
		t.Fatal("admin switch used as radio health")
	}
	ap.Radios[1].AdministrativeOnly = false
	cfg.Groups["other"] = wireless.APGroup{APs: []string{ap.Name}}
	if st := p.Neighbourhood(s).Sticky(&v); st.Suspected {
		t.Fatal("mismatched group supplied sticky verdict")
	}
}
