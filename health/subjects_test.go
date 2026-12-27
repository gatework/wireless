package health_test

import (
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func checkSubject(t *testing.T, x *health.Subjects, id assess.RuleID, key string, pass, fail bool) {
	t.Helper()
	if p, f := x.Supports(id, key, "pass"), x.Supports(id, key, "fail"); p != pass || f != fail {
		t.Errorf("%s %s supported pass/fail %v/%v, want %v/%v", id, key, p, f, pass, fail)
	}
}

func TestSubjectsRejectContradictoryStatus(t *testing.T) {
	t.Parallel()
	s := snapshot()
	x := health.NewSubjects(s)
	checkSubject(t, x, health.RuleAPNotRunning, "ap:AP-1", true, false)
	checkSubject(t, x, health.RuleAPNotRunning, "ap:AP-2", false, true)
	checkSubject(t, x, health.RuleDuplicateMAC, "client:0200-5e10-0001", false, true)
	checkSubject(t, x, health.RuleRadioDown, "band:5G", false, false)
	checkSubject(t, x, health.RuleRadioDown, "band:2.4G", false, true)
	checkSubject(t, x, health.RuleLegacySecurity, "template:old", false, true)
	checkSubject(t, x, health.RuleSharedKeyOnly, "template:old", false, true)
	checkSubject(t, x, health.RuleBandImbalance, "ap:AP-1", false, false)
	checkSubject(t, x, health.RulePoorQualityShare, "ap:AP-1", false, false)
	s.AccessPoints.Facts[0].State = ""
	s.Conflicts.Facts = nil
	x = health.NewSubjects(s)
	checkSubject(t, x, health.RuleAPNotRunning, "ap:AP-1", false, false)
	checkSubject(t, x, health.RuleRadioDown, "band:2.4G", false, false)
	checkSubject(t, x, health.RuleRecentConflicts, "controller", true, false)
}

func TestSubjectsRequireEligibleRadioEvidence(t *testing.T) {
	t.Parallel()
	s := rfSnapshot()
	x := health.NewSubjects(s)
	// Historical numeric thresholds are unknown. Either result can be
	// consistent with a dual-band sample or a 5 GHz radio group.
	checkSubject(t, x, health.RuleBandImbalance, "ap:AP-0", true, true)
	checkSubject(t, x, health.RulePoorQualityShare, "ap:AP-0", true, true)
	checkSubject(t, x, health.RuleCochannel, "group:G/band:5G", true, true)
	checkSubject(t, x, health.RuleCochannel, "group:G/band:2.4G", false, true)
	checkSubject(t, x, health.RuleStickyClients, "ap:AP-0", false, true)
	for i := range s.AccessPoints.Facts {
		ap := &s.AccessPoints.Facts[i]
		ap.Radios[1].Channel = 6
		ap.Radios[0].StateUnknown = true
	}
	x = health.NewSubjects(s)
	checkSubject(t, x, health.RuleRadioDown, "band:5G", false, false)
	checkSubject(t, x, health.RuleBandImbalance, "ap:AP-0", false, false)
	checkSubject(t, x, health.RuleCochannel, "group:G/band:5G", false, false)
	checkSubject(t, x, health.RuleCochannel, "group:G/band:2.4G", false, false)

	s = rfSnapshot()
	s.AccessPoints.Facts = s.AccessPoints.Facts[:1]
	s.AccessPoints.Facts[0].Radios = append(s.AccessPoints.Facts[0].Radios, wireless.Radio{ID: 3, Up: true, Type: "802.11ax(6GHz)", Channel: 5})
	for i := range s.Clients.Facts {
		s.Clients.Facts[i].RadioID = 3
	}
	x = health.NewSubjects(s)
	checkSubject(t, x, health.RuleBandImbalance, "ap:AP-0", false, false)
	checkSubject(t, x, health.RuleStickyClients, "ap:AP-0", false, false)
	checkSubject(t, x, health.RuleCochannel, "group:G/band:6G", false, false)
}

func TestNewRadioCannotResolveWithoutMeasuredUsage(t *testing.T) {
	t.Parallel()
	s := snapshot()
	r := wireless.NewRadio(1)
	r.Up, r.StateUnknown = true, false
	ap := &s.AccessPoints.Facts[0]
	ap.Radios = []wireless.Radio{r}
	key := "ap:AP-1/radio:1"
	checkSubject(t, health.NewSubjects(s), health.RuleRadioBusy, key, false, false)
	if !witnessed(t, s).Unobserved(health.RuleRadioBusy) {
		t.Fatal("unreported usage supplied a positive assessment")
	}
	ap.Radios[0].Usage, ap.Radios[0].UsageUnknown = 0, false
	checkSubject(t, health.NewSubjects(s), health.RuleRadioBusy, key, true, true)
	if witnessed(t, s).Unobserved(health.RuleRadioBusy) {
		t.Fatal("a measured zero was discarded")
	}
}
