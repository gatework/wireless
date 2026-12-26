package roam_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

func TestTrackTimingEvidence(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	a := sight(0, "a", "A", 36, 40, time.Minute)
	b := sight(5, "a", "A", 36, 40, 0)
	for _, tc := range []struct {
		duration    time.Duration
		known, want bool
	}{
		{0, false, false}, {0, true, true}, {2 * time.Minute, false, true}, {270 * time.Second, true, false},
	} {
		b.Online, b.OnlineKnown = tc.duration, tc.known
		tr := p.Analyze([]roam.Observation{a, b})
		if (len(tr.Events) > 0) != tc.want {
			t.Errorf("%+v => %+v", tc, tr.Events)
		}
	}
	s := wireless.NewSnapshot(wireless.Controller{Host: "a"}, t0)
	s.Clients.Facts = []wireless.Client{{OnlineKnown: true}}
	if !roam.Observe(s)[0].OnlineKnown {
		t.Fatal("measured zero lost")
	}
}

func TestInsufficientHistoryCannotBounce(t *testing.T) {
	t.Parallel()
	for _, obs := range [][]roam.Observation{
		{sight(0, "ac1", "A", 1, 40, time.Hour), sight(30, "ac1", "B", 1, 30, time.Minute), sight(60, "ac1", "A", 1, 40, 29*time.Minute)},
		{sight(0, "ac1", "A", 1, 40, time.Hour), sight(0, "ac2", "B", 1, 30, time.Minute), sight(5, "ac1", "A", 1, 40, time.Minute)},
	} {
		if tr := roam.DefaultParams().Analyze(obs); !tr.Insufficient || tr.PingPong != nil {
			t.Errorf("insufficient track = %+v", tr)
		}
	}
}

func TestBurstBeforeFourthAP(t *testing.T) {
	t.Parallel()
	var obs []roam.Observation
	for i, ap := range []string{"A", "B", "C", "A", "B", "C", "A", "D"} {
		obs = append(obs, sight(i, "ac1", ap, 1, 20, 0))
	}
	tr := roam.DefaultParams().Analyze(obs)
	if tr.PingPong == nil || !slices.Equal(tr.PingPong.APs, []string{"A", "B", "C"}) {
		t.Errorf("burst evidence = %+v", tr.PingPong)
	}
	for i := range obs {
		obs[i].Host = string(rune('a' + i))
	}
	if tr := roam.DefaultParams().Analyze(obs); tr.PingPong != nil {
		t.Errorf("same names on different controllers = %+v", tr.PingPong)
	}
}
