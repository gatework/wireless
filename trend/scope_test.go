package trend_test

import (
	"testing"
	"time"

	"github.com/gatework/wireless/trend"
)

func TestUnseenPeerLimitsMobilityOnly(t *testing.T) {
	t.Parallel()
	a := analyzer(t, trend.BySite)
	at := end.Add(-time.Hour)
	add(t, a, sample(at, "ac1", "one", 25, 50))
	add(t, a, sample(at.Add(time.Minute), "ac1", "two", 25, 50))
	local := a.Report([]string{"ac1"}).Groups[0].Current
	if local.Roams == 0 || local.StationHours == 0 {
		t.Fatal("incomplete positive control")
	}
	r := a.Report([]string{"ac1", "ac2"})
	g := r.Groups[0]
	if !r.Incomplete || g.Current.Roams != 0 || g.Current.StationHours != 0 || g.Current.RoamRate != nil ||
		g.Current.Samples != local.Samples || g.Current.Measured != local.Measured || len(g.Hourly) == 0 {
		t.Fatalf("scope lost or suppressed capacity: %+v", g)
	}
	for _, bucket := range g.Hourly {
		if bucket.Metrics.Roams != 0 || bucket.Metrics.StationHours != 0 || bucket.Metrics.RoamRate != nil {
			t.Fatal("hourly mobility bypassed missing peer")
		}
	}
	if a.Report([]string{"ac1"}).Groups[0].Current.Roams != local.Roams {
		t.Fatal("reporting one scope mutated another")
	}
}

func TestFailedPeerBreaksThenRestartsTrack(t *testing.T) {
	t.Parallel()
	a := analyzer(t, trend.BySite)
	at := end.Add(-time.Hour)
	add(t, a, sample(at, "ac1", "one", 25, 50))
	peer := sample(at.Add(time.Minute), "ac2", "other", 25, 50)
	peer.Snapshot.Clients.Facts = nil
	add(t, a, peer)
	peer.Collection = "gap"
	peer.ClientsAt, peer.APsAt = time.Time{}, time.Time{}
	peer.Attempt = at.Add(2 * time.Minute)
	peer.ClientGap, peer.Failure = true, "timeout"
	add(t, a, peer)
	add(t, a, sample(at.Add(3*time.Minute), "ac1", "two", 25, 50))
	report := a.Report([]string{"ac1", "ac2"})
	if report.Groups[0].Current.Roams != 0 || !report.Incomplete {
		t.Fatal("inferred a move over a failed peer")
	}
	add(t, a, sample(at.Add(4*time.Minute), "ac1", "one", 25, 50))
	if a.Report([]string{"ac1", "ac2"}).Groups[0].Current.Roams == 0 {
		t.Fatal("new observations did not restart tracking")
	}
}
