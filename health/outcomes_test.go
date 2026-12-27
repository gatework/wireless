package health_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func TestRecoveryRequiresMatchingAPAndSufficientSample(t *testing.T) {
	t.Parallel()
	check := func(at time.Time, serial string, requests, lost, minimum int) []assess.Observation {
		t.Helper()
		s := snapshot()
		ap := &s.AccessPoints.Facts[0]
		ap.Serial, ap.EchoRequests, ap.LostEchoes = serial, requests, lost
		policy := assess.Policy{Rules: map[assess.RuleID]assess.RulePolicy{
			health.RuleAPEchoLoss: {Params: map[string]any{"min_requests": minimum}},
		}}
		in, err := health.New(policy, nil, options())
		if err != nil {
			t.Fatal(err)
		}
		r, err := in.RunCollected(t.Context(), wireless.NewIndex(s))
		if err != nil {
			t.Fatal(err)
		}
		base := assess.Observation{DeviceKey: "ac1", Rule: string(health.RuleAPEchoLoss), Status: "pass", ObservedAt: at, ObservationID: at.String()}
		return in.Outcomes(r.Controllers[0], base)
	}
	at := time.Now()
	before := check(at, "one", 1500, 100, 1000)
	if len(before) != 1 || before[0].Status != "fail" {
		t.Fatalf("missing failure: %+v", before)
	}
	for _, tc := range []struct {
		serial            string
		requests, minimum int
		want              string
	}{
		{"one", 1500, 1000, "resolved"},
		{"one", 100, 1000, "incomparable"},
		{"one", 1500, 900, "incomparable"},
		{"two", 1500, 1000, "incomparable"},
	} {
		after := check(at.Add(time.Minute), tc.serial, tc.requests, 0, tc.minimum)
		diff := assess.Compare(before, after)
		if len(diff) == 0 {
			t.Fatal("lost outcome")
		}
		for _, d := range diff {
			if d.State != tc.want {
				t.Errorf("case %+v yielded %+v", tc, d)
			}
		}
	}
}
