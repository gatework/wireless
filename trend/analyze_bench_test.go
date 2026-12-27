package trend_test

import (
	"fmt"
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/trend"
)

// BenchmarkTrend48h measures aggregation of decoded snapshots, including
// comparison and hourly reporting. Each device owns a disjoint set of stations.
func BenchmarkTrend48h(b *testing.B) {
	for _, size := range []struct{ controllers, clients int }{{1, 50}, {4, 500}} {
		b.Run(fmt.Sprintf("%dAC_%dclients", size.controllers, size.clients), func(b *testing.B) {
			fleet := make([]trend.Sample, size.controllers)
			for i := range fleet {
				fleet[i] = fleetSample(i, size.clients)
			}
			b.ReportAllocs()
			for b.Loop() {
				replay48h(b, fleet)
			}
			b.ReportMetric(float64(size.controllers*size.clients*1440), "stations/op")
		})
	}
}

func TestTrend48h(t *testing.T) {
	t.Parallel()
	replay48h(t, []trend.Sample{fleetSample(0, 2), fleetSample(1, 2)})
}

func fleetSample(id, clients int) trend.Sample {
	host := fmt.Sprintf("192.0.2.%d", id+1)
	s := wireless.NewSnapshot(wireless.Controller{Host: host}, end)
	s.Clients.Status, s.AccessPoints.Status = evidence.StatusComplete, evidence.StatusComplete
	for i := range (clients + 24) / 25 {
		ap := wireless.AccessPoint{Name: fmt.Sprintf("ap-%d", i), State: wireless.APRun,
			Radios: []wireless.Radio{{Up: true, ID: 1, Usage: 70}}}
		s.AccessPoints.Facts = append(s.AccessPoints.Facts, ap)
	}
	for i := range clients {
		s.Clients.Facts = append(s.Clients.Facts, wireless.Client{
			MAC:    wireless.MAC{2, byte(id), 0, 0, byte(i >> 8), byte(i)},
			APName: s.AccessPoints.Facts[i/25].Name, RadioID: 1, RSSI: 18 + i%25, SSID: "staff",
		})
	}
	return trend.Sample{Controller: host, DeviceKey: host, Site: "office", Snapshot: s}
}

func replay48h(tb testing.TB, fleet []trend.Sample) {
	tb.Helper()
	const window, interval = 24 * time.Hour, 2 * time.Minute
	const rounds = int(window / interval)
	a, err := trend.New(trend.Options{End: end, Window: window, GroupBy: trend.BySite,
		Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()})
	if err != nil {
		tb.Fatal(err)
	}
	for i := range 2 * rounds {
		at := end.Add(time.Duration(i)*interval - 2*window)
		for _, s := range fleet {
			s.Collection = strconv.Itoa(i)
			s.Attempt, s.ClientsAt, s.APsAt = at, at, at
			s.Snapshot.Clients.ObservedAt, s.Snapshot.AccessPoints.ObservedAt = at, at
			if err := a.Add(tb.Context(), s); err != nil {
				tb.Fatal(err)
			}
		}
	}
	report := a.Report(nil)
	if report.Incomplete || report.Total != 1 || len(report.Groups[0].Hourly) != 48 {
		tb.Fatalf("unexpected coverage: %s, groups %d", report.ResultStatus(), report.Total)
	}
	n := len(fleet) * len(fleet[0].Snapshot.Clients.Facts)
	measured := len(fleet) * len(fleet[0].Snapshot.AccessPoints.Facts) * rounds
	wantHours := float64(n*(rounds-1)) * interval.Hours()
	for _, m := range []trend.Metrics{report.Groups[0].Previous, report.Groups[0].Current} {
		if m.Stations != n*rounds || m.Scored != m.Stations || m.Samples != rounds || *m.Peak != n ||
			*m.P95 != n || m.Measured != measured || m.LoadSamples != measured || math.Abs(m.StationHours-wantHours) > 1e-5 {
			tb.Fatalf("unexpected totals: %+v", m)
		}
	}
}
