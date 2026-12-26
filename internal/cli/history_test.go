package cli

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

type recordingSession struct {
	ops.Session
	commands []string
	answers  map[string]string
	reject   string
}

func (s *recordingSession) Collect(_ context.Context, commands []string) (capture.Capture, error) {
	s.commands = append(s.commands, commands...)
	var c capture.Capture
	for _, cmd := range commands {
		o := capture.Output{Command: cmd, Raw: s.answers[cmd], RecordedAt: time.Now()}
		if cmd == s.reject {
			o.Failure = failure.CodeRejected
		}
		c.Outputs = append(c.Outputs, o)
	}
	return c, nil
}

func TestStationSessionReads(t *testing.T) {
	t.Parallel()
	const point = "display wlan client mac-address 0200-5e10-0001 verbose"
	const radio = "display wlan client ap lab-ap radio 1 verbose"
	const track = "display wlan mobility roam-track mac-address 0200-5e10-0001"
	const client = "MAC address: 0200-5e10-0001\nAP name: lab-ap\nRadio ID: 1\n"
	const peer = "MAC address: 0200-5e10-0002\nAP name: lab-ap\nRadio ID: 1\n"
	required := []string{point, "display dot1x connection user-mac 0200-5e10-0001", "display mac-authentication connection user-mac 0200-5e10-0001",
		h3c.CommandAccessPoints, h3c.CommandConflicts, h3c.CommandBlocked}
	q, _ := wireless.ParseQuery("0200-5e10-0001")
	mac, _ := q.MAC()
	dev := device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}.Normalize()
	for _, tc := range []struct {
		name, listing, reject string
		wantPeers             int
		follow                []string
	}{
		{"associated", client, "", 2, []string{radio, track}},
		{"radio rejected", client, radio, 1, []string{radio, track}},
		{"track rejected", client, track, 2, []string{radio, track}},
		// The driver rejects the generated radio command for this AP name.
		// A rejected optional probe must not also block the independent track.
		{"radio outside read policy", "MAC address: 0200-5e10-0001\nAP name: ap-tee-1\nRadio ID: 1\n", "", 1, []string{track}},
		{"absent", "", "", 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base := h3c.New(h3c.Options{})
			read := &stationRead{base: base, point: base.ForStation(mac), query: q, history: true, radioLoad: true, devices: make(map[netip.Addr]stationDevice)}
			session := &recordingSession{reject: tc.reject, answers: map[string]string{point: tc.listing, radio: client + peer, track: "Total entries: 0"}}
			scoped := stationSession{Session: session, read: read, dev: dev}
			c, err := scoped.Collect(t.Context(), read.ProbeCommands(dev, clientDimensions))
			if err != nil || !slices.Equal(session.commands, required) || len(c.Outputs) != len(required) {
				t.Fatalf("first stage %q: %v", session.commands, err)
			}
			pending := read.OptionalCommands(dev)
			if !slices.Equal(pending, tc.follow) {
				t.Fatalf("follow-up plan %q, want %q", pending, tc.follow)
			}
			other := dev
			other.ID = "different-controller"
			if len(read.OptionalCommands(other)) != 0 || !slices.Equal(read.ProbeCommands(other, clientDimensions), required) {
				t.Fatal("follow-up commands leaked to another controller at the same address")
			}
			if len(pending) != 0 {
				var follow capture.Capture
				follow, err = scoped.Collect(t.Context(), pending)
				c.Outputs = append(c.Outputs, follow.Outputs...)
			}
			want := slices.Concat(required, tc.follow)
			if (err != nil) != (tc.reject != "") || !slices.Equal(session.commands, want) {
				t.Fatalf("sent %q, want %q: %v", session.commands, want, err)
			}
			if got := read.ProbeCommands(dev, []evidence.Dimension{wireless.DimensionClients}); !slices.Equal(got, slices.Concat([]string{point}, tc.follow)) {
				t.Fatalf("client receipt probes: %q", got)
			}
			decoded, err := read.DecodeContext(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(tc.follow, track) {
				got, ok := read.device(dev.Mgmt).tracks[mac]
				if !ok || got.valid != (tc.reject != track) || got.at.IsZero() {
					t.Fatalf("independent mobility evidence: %+v", got)
				}
			}
			if got := len(decoded.Clients.Facts); got != tc.wantPeers || len(base.Decode(c).Clients.Facts) != 0 {
				t.Fatalf("point and controller scope mixed: %d client records", got)
			}
			if tc.wantPeers == 1 {
				view := wireless.NewIndex(decoded).Find(q).Clients
				if len(view) != 1 || view[0].RadioLoad.Clients != 0 {
					t.Fatal("rejected radio listing reported a measured load")
				}
			}
			replay := &stationRead{base: base, point: base.ForStation(mac), query: q, radioLoad: true, devices: make(map[netip.Addr]stationDevice)}
			replay.inspect(t.Context(), c)
			if len(replay.OptionalCommands(dev)) != 0 {
				t.Fatal("stored observations scheduled a live follow-up")
			}
			got := replay.ProbeCommands(dev, []evidence.Dimension{wireless.DimensionClients})
			wantRadio := slices.Contains(tc.follow, radio)
			if slices.Contains(got, track) || slices.Contains(got, radio) != wantRadio || !wantRadio && len(got) != 1 {
				t.Fatalf("unexpected probes for cached radio load: %q", got)
			}
		})
	}
}

func TestTracksAreScoped(t *testing.T) {
	t.Parallel()
	cfg, err := bootstrap.Load(t.Context(), bootstrap.Options{Home: t.TempDir(), NoSettings: true, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	const host = "198.51.100.1"
	const other = "198.51.100.2"
	now := time.Now().UTC()
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	obs := []roam.Observation{
		{MAC: mac, Host: host, AP: "one", At: now.Add(-3 * time.Minute)},
		{MAC: mac, Host: other, AP: "two", At: now.Add(-2 * time.Minute)},
		{MAC: mac, Host: host, AP: "three", At: now.Add(-time.Minute)},
		{MAC: mac, Host: host, AP: "future", At: now.Add(time.Minute)},
	}
	if err := cfg.Sightings().Append(t.Context(), obs); err != nil {
		t.Fatal(err)
	}
	a := app{cfg: cfg, env: Env{Now: func() time.Time { return now }}, fresh: &workflow.Freshness{Controllers: []workflow.ControllerFreshness{{Host: host}}}}
	tracks, err := a.tracks(t.Context(), time.Hour, nil)
	if err != nil || len(tracks) != 1 || tracks[0].Sightings != 2 || !tracks[0].Insufficient || len(tracks[0].Events) != 0 {
		t.Fatal(tracks, err)
	}
	a.fresh.Controllers = append(a.fresh.Controllers, workflow.ControllerFreshness{Host: other})
	tracks, err = a.tracks(t.Context(), time.Hour, nil)
	if err != nil || len(tracks) != 1 || len(tracks[0].Events) != 2 {
		t.Fatal(tracks, err)
	}
}
