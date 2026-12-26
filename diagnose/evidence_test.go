package diagnose_test

import (
	"math"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
	"github.com/gatework/wireless/quality"
)

func TestNoNegativeConclusionWithoutEvidence(t *testing.T) {
	t.Parallel()
	d, _ := diagnose.New(diagnose.DefaultOptions())
	m := mac("0200-5e10-0001")
	c := wireless.Client{MAC: m, APName: "AP-1", RadioID: 1, RSSI: 18, Online: time.Hour, SSID: "Corp", AKM: "802.1x", VLAN: 1}
	ix, v := station(c, func(s *wireless.Snapshot) {
		s.AccessPoints.Status = evidence.StatusPartial
		s.MAC = complete(wireless.DimensionMAC, wireless.AuthSession{Kind: wireless.AuthMAC, MAC: m, AuthorizedVLAN: 2})
	})
	got := codes(d.Client(ix, &v, nil))
	if slices.Contains(got, diagnose.CodeCoverageGap) || slices.Contains(got, diagnose.CodeVLANMismatch) || !slices.Contains(got, diagnose.CodeNoSession) {
		t.Fatalf("incomplete topology, unrelated session = %v", got)
	}
	ix, v = station(wireless.Client{MAC: m, APName: "AP-1", RadioID: 1}, nil)
	if rep := d.Client(ix, &v, nil); rep.Signal.Estimated || rep.Quality.Grade != quality.GradeUnknown {
		t.Fatalf("estimated absent signal %+v", rep.Signal)
	}
}

func TestIPv4ReuseIsNotProofOfConflict(t *testing.T) {
	t.Parallel()
	d, _ := diagnose.New(diagnose.DefaultOptions())
	c := wireless.Client{MAC: mac("0200-5e10-0001"), IPv4: netip.MustParseAddr("192.0.2.1"), VLAN: 10}
	ix, v := station(c, func(s *wireless.Snapshot) {
		s.Clients.Facts = append(s.Clients.Facts, wireless.Client{MAC: mac("0200-5e10-0002"), IPv4: c.IPv4, VLAN: 20})
	})
	for _, f := range d.Client(ix, &v, nil).Findings {
		if f.Code == diagnose.CodeDuplicateIP {
			if f.Level != diagnose.LevelWarn {
				t.Errorf("duplicate IP = %+v", f)
			}
			return
		}
	}
	t.Fatal("missing duplicate IP clue")
}

func TestDiagnoserOwnsProfile(t *testing.T) {
	t.Parallel()
	opts := diagnose.DefaultOptions()
	d, _ := diagnose.New(opts)
	opts.Quality.Signal[0].Score = 50
	d.Quality().Weights[quality.FactorSignal] = 10
	if p := d.Quality(); p.Signal[0].Score != 0 || p.Weights[quality.FactorSignal] != 0.4 {
		t.Fatal("mutable shared profile")
	}
	opts.Thresholds.EchoLoss = math.NaN()
	if _, err := diagnose.New(opts); err == nil {
		t.Fatal("accepted NaN")
	}
}
