package trend_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/trend"
)

func pairedSamples(at time.Time) []trend.Sample {
	pair := []trend.Sample{sample(at, "ac1", "lobby", 30, 20), sample(at, "ac2", "lobby", 30, 90)}
	for i, s := range pair {
		ap := &s.Snapshot.AccessPoints.Facts[0]
		ap.ID, ap.Serial = i+1, "LAB-ONE"
		ap.MAC = wireless.MAC{2, 0, 0x5e, 0x10, 0, 10}
		for j := range s.Snapshot.Clients.Facts {
			c := &s.Snapshot.Clients.Facts[j]
			c.APID, c.BSSID = ap.ID, wireless.MAC{2, 0, 0x5e, 0x10, 0, 11}
		}
	}
	pair[0].Snapshot.AccessPoints.Facts[0].TunnelRole = wireless.TunnelMaster
	pair[1].Snapshot.AccessPoints.Facts[0].TunnelRole = wireless.TunnelBackup
	return pair
}

func TestAnalyzer_AddBatch(t *testing.T) {
	t.Parallel()
	a := analyzer(t, trend.BySite)
	pair := pairedSamples(end.Add(-time.Hour))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := a.AddBatch(ctx, pair); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	pair[1].Collection = "other"
	if err := a.AddBatch(t.Context(), pair); err == nil {
		t.Fatal("mixed collections contributed to one comparison")
	}
	if r := a.Report(nil); r.Total != 0 || r.Current.ClientSamples != 0 {
		t.Fatal("invalid batch left partial results")
	}
	pair[1].Collection = pair[0].Collection
	if err := a.AddBatch(t.Context(), pair); err != nil {
		t.Fatal(err)
	}
	r := a.Report(nil)
	m := r.Groups[0].Current
	if m.Stations != 2 || m.Measured != 1 || m.Busy != 0 || m.Peak == nil || *m.Peak != 2 {
		t.Fatalf("paired metrics: %+v", m)
	}
	for i, s := range pair {
		if len(s.Snapshot.Clients.Facts) != 2 || len(s.Snapshot.AccessPoints.Facts) != 1 ||
			s.Snapshot.AccessPoints.Facts[0].ID != i+1 || s.Snapshot.Clients.Facts[0].APID != i+1 {
			t.Fatal("analysis modified the original observations")
		}
	}
}

func TestBatchKeepsConflictingClientOnMirroredAP(t *testing.T) {
	t.Parallel()
	for _, by := range []trend.GroupBy{trend.BySite, trend.BySSID} {
		t.Run(string(by), func(t *testing.T) {
			t.Parallel()
			a := analyzer(t, by)
			pair := pairedSamples(end.Add(-time.Hour))
			pair[1].Snapshot.Clients.Facts[0].BSSID[5]++
			if err := a.AddBatch(t.Context(), pair); err != nil {
				t.Fatal(err)
			}
			r := a.Report(nil)
			m := r.Groups[0].Current
			if !slices.Contains(r.Current.Reasons, "ambiguous_station") || m.Stations != 3 ||
				m.Measured != 1 || m.Busy != 0 || m.RSSISamples != 2 {
				t.Fatalf("lost independent evidence or repeated the backup radio: %+v", r)
			}
		})
	}
}

func TestBatchDistinguishesTakeoverFromRealInterAC(t *testing.T) {
	t.Parallel()
	at := end.Add(-time.Hour)
	for _, tc := range []struct {
		name, host, serial string
		moves              int
	}{
		{"third controller", "ac3", "", 2},
		{"different AP on former peer", "ac2", "LAB-TWO", 2},
		{"same AP on former peer", "ac2", "LAB-ONE", 0},
		{"placeholder serial on former peer", "ac2", "unknown", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := analyzer(t, trend.BySite)
			if err := a.AddBatch(t.Context(), pairedSamples(at)); err != nil {
				t.Fatal(err)
			}
			next := sample(at.Add(time.Minute), tc.host, "lobby", 30, 10)
			next.Snapshot.AccessPoints.Facts[0].Serial = tc.serial
			add(t, a, next)
			m := a.Report(nil).Groups[0].Current
			if m.Stations != 4 || m.InterAC != tc.moves || m.StationHours != (time.Duration(tc.moves)*time.Minute).Hours() {
				t.Fatalf("unexpected same-name AP movement: %+v", m)
			}
		})
	}
}

func TestBatchSeparatesClientAndAPWindows(t *testing.T) {
	t.Parallel()
	a := analyzer(t, trend.BySite)
	at := end.Add(-2 * time.Hour)
	pair := pairedSamples(at)
	pair[1].ClientsAt = at.Add(-time.Second)
	pair[1].Snapshot.Clients.ObservedAt = pair[1].ClientsAt
	if err := a.AddBatch(t.Context(), pair); err != nil {
		t.Fatal(err)
	}
	r := a.Report(nil)
	g := r.Groups[0]
	if g.Previous.Stations != 2 || g.Previous.Measured != 0 || g.Current.Stations != 2 || g.Current.Measured != 1 ||
		r.Previous.ClientSamples != 1 || r.Current.ClientSamples != 1 || r.Current.APSamples != 2 {
		t.Fatalf("joined across adjacent windows: %+v", r)
	}
}

func TestBatchRetainsThirdControllerClaim(t *testing.T) {
	t.Parallel()
	at := end.Add(-time.Hour)
	for _, order := range []string{"streamed", "in batch"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			a := analyzer(t, trend.BySite)
			pair := pairedSamples(at)
			peer := sample(at, "ac3", "other", 22, 20)
			peer.APsAt = time.Time{}
			peer.Snapshot.AccessPoints.Facts = nil
			if order == "streamed" {
				add(t, a, peer)
			} else {
				pair = append(pair, peer)
			}
			if err := a.AddBatch(t.Context(), pair); err != nil {
				t.Fatal(err)
			}
			r := a.Report(nil)
			if !slices.Contains(r.Current.Reasons, "ambiguous_station") || r.Groups[0].Current.Stations != 6 {
				t.Fatalf("third claim allowed suppression: %+v", r)
			}
		})
	}
}

func TestPointLookupDoesNotEstablishFleetCoverage(t *testing.T) {
	t.Parallel()
	for _, batch := range []bool{false, true} {
		a := analyzer(t, trend.BySite)
		pair := pairedSamples(end.Add(-time.Hour))
		s := pair[1].Snapshot
		s.Station = &wireless.StationCoverage{
			MAC: s.Clients.Facts[0].MAC, Association: s.Clients.Status,
			Peers: s.Clients.Status, ObservedAt: s.Clients.ObservedAt,
		}
		if batch {
			if err := a.AddBatch(t.Context(), pair); err != nil {
				t.Fatal(err)
			}
		} else {
			for _, sample := range pair {
				if err := a.Add(t.Context(), sample); err != nil {
					t.Fatal(err)
				}
			}
		}
		r := a.Report(nil)
		if r.Current.APSamples != 2 || r.Current.ClientSamples != 1 || !slices.Contains(r.Current.Reasons, "incomplete_clients") {
			t.Errorf("batch %t: targeted stations counted as a full poll: %+v", batch, r.Current)
		}
	}
}
