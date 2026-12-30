package trend_test

import (
	"strconv"
	"testing"
	"time"

	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/trend"
)

// BenchmarkTrendMobility exercises the moving-station path absent from the
// steady fleet benchmark. Ten percent of clients cycle among three APs.
func BenchmarkTrendMobility(b *testing.B) {
	const polls, clients, moving = 60, 200, 20
	opts := trend.Options{
		End: end, Window: 2 * time.Hour, GroupBy: trend.BySite,
		Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams(),
	}
	samples := make([]trend.Sample, polls)
	for i := range samples {
		s := fleetSample(0, clients)
		at := end.Add(time.Duration(i-polls) * 2 * time.Minute)
		s.Collection = strconv.Itoa(i)
		s.Attempt, s.ClientsAt, s.APsAt = at, at, at
		s.Snapshot.Clients.ObservedAt, s.Snapshot.AccessPoints.ObservedAt = at, at
		for j := range moving {
			s.Snapshot.Clients.Facts[j].APName = s.Snapshot.AccessPoints.Facts[(i+j)%3].Name
		}
		samples[i] = s
	}
	b.ReportAllocs()
	for b.Loop() {
		a, err := trend.New(opts)
		if err != nil {
			b.Fatal(err)
		}
		for _, s := range samples {
			if err := a.Add(b.Context(), s); err != nil {
				b.Fatal(err)
			}
		}
		m := a.Report(nil).Groups[0].Current
		if m.Roams != moving*(polls-1) || m.PingPong != moving*(polls-opts.Roaming.Burst) {
			b.Fatalf("unexpected movement counts: %+v", m)
		}
	}
}
