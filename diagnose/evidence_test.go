package diagnose_test

import (
	"encoding/json"
	"math"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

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

func TestChannelUsageJSON(t *testing.T) {
	t.Parallel()
	d, _ := diagnose.New(diagnose.DefaultOptions())
	for _, tc := range []struct {
		name         string
		up, unknown  bool
		usage        int
		status, want string
	}{
		{"missing", false, false, 0, "missing", "null"},
		{"down", false, false, 0, "down", "null"},
		{"state missing", false, false, 0, "unknown", "null"},
		{"unknown", true, true, 0, "unknown", "null"},
		{"measured zero", true, false, 0, "measured", "0"},
		{"measured full", true, false, 100, "measured", "100"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := wireless.Client{MAC: mac("0200-5e10-0001"), APName: "AP-1", RadioID: 1, Online: time.Hour, IPv4State: wireless.AddressInvalid, AKM: "802.1x", Username: "alice"}
			ix, v := station(c, func(s *wireless.Snapshot) {
				s.Dot1X = complete(wireless.DimensionDot1X, wireless.AuthSession{Kind: wireless.AuthDot1X, MAC: c.MAC, Username: "bob", InitialVLAN: 1, AuthorizedVLAN: 42})
				s.AccessPoints.Facts[0].Radios = []wireless.Radio{{ID: 1, Up: tc.up, StateUnknown: tc.name == "state missing", Usage: tc.usage, UsageUnknown: tc.unknown}}
				if tc.name == "missing" {
					s.AccessPoints.Facts = nil
				}
			})
			r := d.Client(ix, &v, nil)
			got := codes(r)
			if !slices.Contains(got, diagnose.CodeIPv4Unknown) || slices.Contains(got, diagnose.CodeNoIPv4) || slices.Contains(got, diagnose.CodeVLANOverride) || slices.Contains(got, diagnose.CodeNoSession) || !slices.Contains(got, diagnose.CodeUnverifiedSession) {
				t.Fatalf("unsupported conclusion: %v", got)
			}
			b, err := json.Marshal(r.Signal)
			if err != nil {
				t.Fatal(err)
			}
			var sig map[string]json.RawMessage
			if err := json.Unmarshal(b, &sig); err != nil || string(sig["channel_usage_percent"]) != tc.want || r.Signal.ChannelUsageStatus != tc.status {
				t.Fatalf("signal=%s error=%v", b, err)
			}
		})
	}
}

func TestUnknownRadioStateDoesNotImplyDownOrMeasurement(t *testing.T) {
	t.Parallel()
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c := wireless.Client{MAC: mac("0200-5e10-0001"), APName: "AP-1", RadioID: 1, RSSI: 24}
	ix, v := station(c, func(s *wireless.Snapshot) {
		r := &s.AccessPoints.Facts[0].Radios[0]
		r.Up = false
		r.StateUnknown = true
	})
	rep := d.Client(ix, &v, nil)
	if rep.Signal.ChannelUsageStatus != "unknown" || rep.Signal.ChannelUsage != nil || rep.Signal.Estimated || !slices.Contains(codes(rep), diagnose.CodeEvidencePartial) {
		t.Errorf("missing radio state: %+v; findings: %v", rep.Signal, codes(rep))
	}
}

func TestConflictTimeBoundedByObservation(t *testing.T) {
	t.Parallel()
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c := wireless.Client{MAC: mac("0200-5e10-0001"), IPv4: netip.MustParseAddr("192.0.2.21")}
	ix, v := station(c, func(s *wireless.Snapshot) {
		s.Conflicts = complete(wireless.DimensionConflicts, wireless.IPConflict{NewMAC: c.MAC, IP: c.IPv4, At: s.CollectedAt}, wireless.IPConflict{NewMAC: c.MAC, IP: c.IPv4})
		s.Conflicts.ObservedAt = s.CollectedAt.Add(-time.Hour)
	})
	if got := codes(d.Client(ix, &v, nil)); slices.Contains(got, diagnose.CodeConflicts) || !slices.Contains(got, diagnose.CodeEvidencePartial) {
		t.Errorf("future or undated conflict: %v", got)
	}
}

func TestClientRequiresComparableRadioAndBlockEvidence(t *testing.T) {
	t.Parallel()
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c := wireless.Client{MAC: mac("0200-5e10-0001"), APName: "AP-1", RadioID: 1, RSSI: 12, Online: time.Hour}
	for _, tc := range []struct {
		name                               string
		apOffset, blockOffset              time.Duration
		noClientTime, wantRadio, wantBlock bool
	}{
		{name: "inclusive boundary", apOffset: 30 * time.Minute, blockOffset: -30 * time.Minute, wantRadio: true, wantBlock: true},
		{name: "older radio", apOffset: -30*time.Minute - time.Nanosecond, wantBlock: true},
		{name: "newer block", blockOffset: 30*time.Minute + time.Nanosecond, wantRadio: true},
		{name: "only snapshot time", noClientTime: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ix, v := station(c, func(s *wireless.Snapshot) {
				s.AccessPoints.Facts[0].LostEchoes = 500
				s.AccessPoints.ObservedAt = s.Clients.ObservedAt.Add(tc.apOffset)
				s.Blocked = complete(wireless.DimensionBlocked, wireless.BlockedMAC{MAC: c.MAC, Source: "static"})
				s.Blocked.ObservedAt = s.Clients.ObservedAt.Add(tc.blockOffset)
				if tc.noClientTime {
					s.Clients.ObservedAt = time.Time{}
				}
			})
			r := d.Client(ix, &v, nil)
			got := codes(r)
			_, airtime := r.Quality.Factors[quality.FactorAirtime]
			if r.Signal.Estimated != tc.wantRadio || (r.Signal.ChannelUsage != nil) != tc.wantRadio || airtime != tc.wantRadio ||
				slices.Contains(got, diagnose.CodeEchoLoss) != tc.wantRadio || slices.Contains(got, diagnose.CodeCoverageGap) != tc.wantRadio ||
				slices.Contains(got, diagnose.CodeBlocked) != tc.wantBlock || slices.Contains(got, diagnose.CodeEvidencePartial) != (!tc.wantRadio || !tc.wantBlock) {
				t.Fatalf("signal=%+v quality=%+v codes=%v", r.Signal, r.Quality, got)
			}
			if r.Signal.RSSI != c.RSSI || v.Radio == nil || v.AP == nil || len(v.Blocked) != 1 || !ix.Snapshots()[0].AccessPoints.Status.Complete() {
				t.Fatal("lost station measurement or changed indexed evidence")
			}
		})
	}
}

func TestNonOperationalRadioOmitsMeasurements(t *testing.T) {
	t.Parallel()
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c := wireless.Client{MAC: mac("0200-5e10-0001"), APName: "AP-1", RadioID: 1, RSSI: 24}
	for _, tc := range []struct {
		name       string
		state      wireless.APState
		adminOnly  bool
		wantStatus string
	}{
		{name: "idle AP", state: wireless.APIdle, wantStatus: "missing"},
		{name: "administrative switch only", state: wireless.APRun, adminOnly: true, wantStatus: "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ix, v := station(c, func(s *wireless.Snapshot) {
				ap := &s.AccessPoints.Facts[0]
				ap.State = tc.state
				for i := range ap.Radios {
					ap.Radios[i].AdministrativeOnly = tc.adminOnly
				}
			})
			got := d.Client(ix, &v, nil)
			if got.Signal.ChannelUsageStatus != tc.wantStatus || got.Signal.Estimated || got.Signal.ChannelUsage != nil || !slices.Contains(codes(got), diagnose.CodeEvidencePartial) || slices.Contains(codes(got), diagnose.CodeBand24) {
				t.Fatalf("signal=%+v codes=%v", got.Signal, codes(got))
			}
		})
	}
}
