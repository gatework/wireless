package trend_test

import (
	"testing"
	"time"

	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/trend"
)

func TestTrendPreservesContinuousPollsInsideBurst(t *testing.T) {
	t.Parallel()
	points := []struct {
		minute int
		ap     string
	}{
		{0, "A"}, {1, "B"}, {8, "B"}, {15, "B"}, {16, "C"},
		{24, "A"}, {32, "B"}, {40, "C"}, {48, "A"},
	}
	for _, tc := range []struct {
		name string
		omit int
		want int
	}{
		{"continuous stay", -1, 1},
		{"fourteen minute gap", 8, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := analyzer(t, trend.BySite)
			obs := make([]roam.Observation, 0, len(points))
			for _, point := range points {
				if point.minute == tc.omit {
					continue
				}
				s := sample(end.Add(time.Duration(point.minute-60)*time.Minute), "ac1", point.ap, 20, 30)
				s.Snapshot.Clients.Facts = s.Snapshot.Clients.Facts[:1]
				obs = append(obs, roam.Observe(s.Snapshot)[0])
				add(t, a, s)
			}
			track := roam.DefaultParams().Analyze(obs)
			if len(track.Events) != 6 || (track.PingPong != nil) != (tc.want == 1) {
				t.Fatalf("unexpected reference track: %+v", track)
			}
			m := a.Report(nil).Groups[0].Current
			if m.Roams != len(track.Events) || m.PingPong != tc.want {
				t.Fatalf("roams=%d ping-pong=%d, want %d and %d", m.Roams, m.PingPong, len(track.Events), tc.want)
			}
		})
	}
}
