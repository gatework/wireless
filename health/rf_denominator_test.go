package health_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func TestRFIncompleteChannelDenominator(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(*wireless.Radio)
	}{
		{"missing_channel", func(r *wireless.Radio) { r.Channel = 0 }},
		{"administrative_only", func(r *wireless.Radio) { r.AdministrativeOnly = true }},
		{"unknown_band", func(r *wireless.Radio) { r.Type = "" }},
		{"contradictory_channel", func(r *wireless.Radio) { r.Channel = 3 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := rfSnapshot()
			other := rfSnapshot()
			for i := range other.AccessPoints.Facts {
				ap := &other.AccessPoints.Facts[i]
				ap.Name = "other-" + ap.Name
				ap.Group = "other"
			}
			s.AccessPoints.Facts = append(s.AccessPoints.Facts, other.AccessPoints.Facts...)
			// Five known radios and one incomplete row could cross the density threshold.
			radio := s.AccessPoints.Facts[0].Radios[0]
			radio.ID = 3
			tc.change(&radio)
			s.AccessPoints.Facts[0].Radios = append(s.AccessPoints.Facts[0].Radios, radio)
			r := witnessed(t, s)
			out := ruleOutcome(t, r, health.RuleCochannel)
			if len(out.Missing) == 0 || out.Findings != 3 {
				t.Errorf("expected one verified 5GHz group and both 2.4GHz overlap findings with a gap, got %+v", out)
			}
			x := health.NewSubjects(s)
			checkSubject(t, x, health.RuleCochannel, "group:G/band:5G", false, false)
			checkSubject(t, x, health.RuleCochannel, "group:other/band:5G", true, true)
			checkSubject(t, x, health.RuleCochannel, "group:G/band:2.4G", false, true)
		})
	}
}

func TestRFIncompleteBandDenominator(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(*wireless.Client)
	}{
		{"unknown_radio", func(c *wireless.Client) { c.RadioID = 99 }},
		{"unbound", func(c *wireless.Client) { c.RadioID = 0; c.Channel = 0 }},
		{"conflicting_channel", func(c *wireless.Client) { c.Channel = 36 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := rfSnapshot()
			tc.change(&s.Clients.Facts[0])
			r := witnessed(t, s)
			ap := &s.AccessPoints.Facts[0]
			out := ruleOutcome(t, r, health.RuleBandImbalance)
			if out.State != assess.RuleSkipped || out.Findings != 0 || r.APCoverage(health.RuleBandImbalance, ap) != "not_assessed" {
				t.Errorf("unverified client changed AP band ratio: %+v", out)
			}
			checkSubject(t, health.NewSubjects(s), health.RuleBandImbalance, "ap:AP-0", false, false)
		})
	}
}

func TestRFPolicyCoverageRequiresComparableTime(t *testing.T) {
	t.Parallel()
	s := rfSnapshot()
	s.Configuration.ObservedAt = s.CollectedAt.Add(-time.Hour)
	r := witnessed(t, s)
	if got := r.APCoverage(health.RulePolicyConflict, &s.AccessPoints.Facts[0]); got != "not_assessed" {
		t.Errorf("skewed AP policy looks assessed: %q", got)
	}
}

func TestRFZeroDenominatorCannotPass(t *testing.T) {
	t.Parallel()
	s := rfSnapshot()
	s.Clients.Facts = nil
	p := assess.Policy{Rules: map[assess.RuleID]assess.RulePolicy{
		health.RuleBandImbalance: {Params: map[string]any{"min_clients": 0}},
		health.RuleCochannel:     {Params: map[string]any{"min_radios": 0}},
	}}
	in, err := health.New(p, nil, options())
	if err != nil {
		t.Fatal(err)
	}
	report, err := in.RunWitnessed(t.Context(), wireless.NewIndex(s), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := report.Controllers[0]
	if !r.Unobserved(health.RuleBandImbalance) {
		t.Fatal("zero clients supplied a passing ratio")
	}
	for i := range s.AccessPoints.Facts {
		ap := &s.AccessPoints.Facts[i]
		ap.Radios = ap.Radios[1:]
		ap.Radios[0].Channel = 6
	}
	report, err = in.RunWitnessed(t.Context(), wireless.NewIndex(s), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Controllers[0].Unobserved(health.RuleCochannel) {
		t.Fatal("zero 5GHz radios supplied a passing ratio")
	}
}

func TestHealthAdmissionGapCannotFailOrRecover(t *testing.T) {
	t.Parallel()
	s := snapshot()
	s.Dot1X = complete[wireless.AuthSession](wireless.DimensionDot1X)
	s.MAC = complete[wireless.AuthSession](wireless.DimensionMAC)
	c := &s.Clients.Facts[0]
	c.SSID, c.AKM, c.UserAuth = "Old", "802.1x", "802.1x"
	r := witnessed(t, s)
	out := ruleOutcome(t, r, health.RuleClientNoSession)
	if out.State != assess.RuleSkipped || out.Findings != 0 || len(out.Missing) != 1 || out.Missing[0] != wireless.DimensionConfiguration {
		t.Errorf("conflicting authentication supplied a verdict: %+v", out)
	}
	checkSubject(t, health.NewSubjects(s), health.RuleClientNoSession, "client:0200-5e10-0001", false, false)
	cfg, _ := s.Config()
	cfg.Templates["old"] = wireless.ServiceTemplate{Name: "old", SSID: "Old", Enabled: true, AKM: "dot1x", ClientSecurity: "dot1x"}
	if got := ruleOutcome(t, witnessed(t, s), health.RuleClientNoSession); got.Findings != 1 {
		t.Fatal("lost verified absence", got)
	}
}

func TestRFDensityRecoveryRequiresCompleteGroup(t *testing.T) {
	t.Parallel()
	p := assess.Policy{Rules: map[assess.RuleID]assess.RulePolicy{
		health.RuleCochannel: {Params: map[string]any{"min_radios": 4}},
	}}
	in, err := health.New(p, nil, options())
	if err != nil {
		t.Fatal(err)
	}
	outcomes := func(channels []int, offset time.Duration) []assess.Observation {
		t.Helper()
		s := rfSnapshot()
		for i, ch := range channels {
			ap := &s.AccessPoints.Facts[i]
			ap.Radios[0].Channel = ch
			ap.Radios[1].Channel = 6
		}
		s.AccessPoints.ObservedAt = s.AccessPoints.ObservedAt.Add(offset)
		report, err := in.RunWitnessed(t.Context(), wireless.NewIndex(s), nil)
		if err != nil {
			t.Fatal(err)
		}
		at := s.AccessPoints.ObservedAt
		return in.Outcomes(report.Controllers[0], assess.Observation{DeviceKey: "ac1", Rule: string(health.RuleCochannel), Status: "pass", ObservedAt: at, ObservationID: at.String()})
	}
	before := outcomes([]int{36, 36, 36, 36, 36}, 0)
	for _, tc := range []struct {
		last int
		want string
	}{{0, "incomparable"}, {52, "resolved"}} {
		after := outcomes([]int{36, 40, 44, 48, tc.last}, time.Minute)
		diff := assess.Compare(before, after)
		if len(diff) == 0 {
			t.Fatal("lost prior RF outcome")
		}
		for _, d := range diff {
			if d.State != tc.want {
				t.Fatalf("last channel %d: got %s, want %s", tc.last, d.State, tc.want)
			}
		}
	}
}
