package observations_test

import (
	"os"
	"testing"
)

// BenchmarkSQLiteTrend48h includes SDK verification and H3C parsing of the
// complete replay. Build and close the private database outside the timer.
func BenchmarkSQLiteTrend48h(b *testing.B) {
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
	b.ReportMetric(float64(info.Size()), "db-bytes")
	b.ReportMetric(float64(2*replayRounds*replayClients*len(l.controllers)), "stations/op")
}
