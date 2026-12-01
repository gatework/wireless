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
		{"absent", "", "", 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base := h3c.New(h3c.Options{})
			read := &stationRead{base: base, point: base.ForStation(mac), query: q, history: true, radioLoad: true, devices: make(map[netip.Addr]stationDevice)}
			session := &recordingSession{reject: tc.reject, answers: map[string]string{point: tc.listing, radio: client + peer, track: "Total entries: 0"}}
			c, err := (stationSession{Session: session, read: read, dev: dev}).Collect(t.Context(), read.ProbeCommands(dev, clientDimensions))
			c.Host = dev.Mgmt
			want := slices.Concat(required, tc.follow)
			if (err != nil) != (tc.reject != "") || !slices.Equal(session.commands, want) {
				t.Fatalf("sent %q, want %q: %v", session.commands, want, err)
			}
			if got := read.ProbeCommands(dev, []evidence.Dimension{wireless.DimensionClients}); !slices.Equal(got, slices.Concat([]string{point}, tc.follow)) {
				t.Fatalf("client receipt probes: %q", got)
			}
			if got := len(read.Decode(c).Clients.Facts); got != tc.wantPeers || len(base.Decode(c).Clients.Facts) != 0 {
				t.Fatalf("point and controller scope mixed: %d client records", got)
			}
			if tc.reject != "" {
				view := wireless.NewIndex(read.Decode(c)).Find(q).Clients
				if len(view) != 1 || view[0].RadioLoad.Clients != 0 {
					t.Fatal("rejected radio listing reported a measured load")
				}
			}
			replay := &stationRead{base: base, point: base.ForStation(mac), query: q, radioLoad: true, devices: make(map[netip.Addr]stationDevice)}
			replay.inspect(t.Context(), c)
			got := replay.ProbeCommands(dev, []evidence.Dimension{wireless.DimensionClients})
			if slices.Contains(got, track) || slices.Contains(got, radio) != (tc.wantPeers != 0) {
				t.Fatalf("unexpected probes for cached radio load: %q", got)
			}
		})
	}
}
