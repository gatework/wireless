package health_test

import (
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func TestAPAlertsUseEnabledRulesAndLocalSubjects(t *testing.T) {
	t.Parallel()
	s := snapshot()
	other := snapshot()
	other.Controller.Host = "198.51.100.2"
	other.AccessPoints.Status = evidence.StatusPartial
	ix := wireless.NewIndex(s, other)
	for _, tc := range []struct {
		name      string
		policy    assess.Policy
		run, idle int
	}{
		{name: "default", run: 3, idle: 1},
		{name: "busy only", policy: assess.Policy{OnlyEnabled: true, Rules: map[assess.RuleID]assess.RulePolicy{
			health.RuleRadioBusy: {Enabled: new(true)},
		}}, run: 1},
		{name: "higher thresholds", policy: assess.Policy{Rules: map[assess.RuleID]assess.RulePolicy{
			health.RuleRadioBusy:  {Params: map[string]any{"busy_percent": 91}},
			health.RuleAPEchoLoss: {Params: map[string]any{"max_loss_percent": 5.0}},
		}}, run: 1, idle: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in, err := health.New(tc.policy, nil, options())
			if err != nil {
				t.Fatal(err)
			}
			alerts, err := in.APAlerts(t.Context(), ix)
			if err != nil || len(alerts[&s.AccessPoints.Facts[0]].Alerts) != tc.run || len(alerts[&s.AccessPoints.Facts[1]].Alerts) != tc.idle ||
				len(alerts[&other.AccessPoints.Facts[0]].Alerts) != 0 || len(alerts[&other.AccessPoints.Facts[1]].Alerts) != 0 {
				t.Fatalf("wrong APs: %+v, %v", alerts, err)
			}
		})
	}
}

func TestAPAlertsOnlyFlagApplicableGaps(t *testing.T) {
	t.Parallel()
	for _, enabled := range []bool{false, true} {
		s := snapshot()
		s.AccessPoints.Facts = append(s.AccessPoints.Facts, wireless.AccessPoint{
			Name: "AP-3", State: wireless.APRun, EchoRequests: 15000,
			Radios: []wireless.Radio{{ID: 1, Up: true, Usage: 10}},
		})
		in, err := health.New(assess.Policy{Rules: map[assess.RuleID]assess.RulePolicy{
			health.RuleAPEchoLoss: {Enabled: &enabled, Params: map[string]any{"min_requests": 12000}},
		}}, nil, options())
		if err != nil {
			t.Fatal(err)
		}
		got, err := in.APAlerts(t.Context(), wireless.NewIndex(s))
		if err != nil || got[&s.AccessPoints.Facts[0]].Missing != enabled ||
			got[&s.AccessPoints.Facts[1]].Missing || got[&s.AccessPoints.Facts[2]].Missing {
			t.Fatalf("enabled=%t, reports=%+v, err=%v", enabled, got, err)
		}
	}
}
