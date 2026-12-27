package observations_test

import (
	"os"
	"testing"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/internal/workflow"
)

// BenchmarkSQLiteTrend48h includes SDK verification and H3C parsing of the
// complete replay. Build and close the private database outside the timer.
func BenchmarkSQLiteTrend48h(b *testing.B) {
	l, size := replayDatabase(b)
	b.ReportAllocs()
	for b.Loop() {
		report, err := l.replay(b.Context(), nil)
		if err != nil {
			b.Fatal(err)
		}
		l.check(b, report, replayRounds, replayRounds)
		if len(report.Groups[0].Hourly) != 48 {
			b.Fatalf("got %d hourly buckets", len(report.Groups[0].Hourly))
		}
	}
	b.ReportMetric(float64(size), "db-bytes")
	b.ReportMetric(float64(2*replayRounds*replayClients*len(l.controllers)), "stations/op")
}

// BenchmarkSQLiteStation48h replays 72,000 station rows for a single target
// across two controllers. Every report is checked inside its benchmark.
func BenchmarkSQLiteStation48h(b *testing.B) {
	l, size := replayDatabase(b)
	h := observations.History{Path: l.path, Targets: l.controllers}
	mac := wireless.MAC{2, 0, 0x5e, 0x10, 0, 1}
	keep := func(m wireless.MAC) bool { return m == mac }
	b.Run("timeline", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			d, err := workflow.Timeline(b.Context(), h, l.vendor, mac, epoch, l.opts.End, l.opts.Roaming, map[string]bool{"ac1": true, "ac2": true})
			if err != nil || d.Incomplete || len(d.Events) != 2*replayRounds {
				b.Fatalf("events=%d, err=%v", len(d.Events), err)
			}
		}
		b.ReportMetric(float64(size), "db-bytes")
	})
	b.Run("mobility", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			tracks, found, err := workflow.Mobility(b.Context(), h, l.vendor, epoch, l.opts.End, l.opts.Roaming, keep)
			if err != nil || !found || len(tracks) != 1 || tracks[0].Sightings != 2*replayRounds {
				b.Fatalf("tracks=%d, err=%v", len(tracks), err)
			}
		}
		b.ReportMetric(float64(size), "db-bytes")
	})
}

func replayDatabase(b *testing.B) (*replayLab, int64) {
	b.Helper()
	l, db := newReplayLab(b)
	for i := range 2 * replayRounds {
		if err := db.Save(b.Context(), l.collection(b, i)); err != nil {
			b.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		b.Fatal(err)
	}
	info, err := os.Stat(l.path)
	if err != nil {
		b.Fatal(err)
	}
	return l, info.Size()
}
