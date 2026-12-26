package observation

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netparse/observation"

	"github.com/gatework/netops/evidence"
)

func TestWirelessObservationProjection(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC()
	c := capture.Capture{Host: netip.MustParseAddr("192.0.2.1"), Outputs: []capture.Output{
		{Command: "display wlan client verbose", RecordedAt: at, Raw: "Total number of clients: 1\n MAC address : 0200-0000-0010\n IPv4 address : 192.0.2.10\n IPv6 address : 2001:db8::10\n AP name : AP-1\n SSID : staff\n VLAN ID : 20\n"},
		{Command: "display wlan ap all verbose", RecordedAt: at.Add(-time.Hour), Raw: "Total number of APs: 1\nAP name : AP-1\nAP ID : 1\nState : Run\nMAC address : 0200-0000-0050\nIP address : 198.51.100.5\n"},
	}}
	p, err := Project(t.Context(), c)
	if err != nil || p.Schema != observation.Schema || p.Snapshot.Kind != observation.Wireless || len(p.Snapshot.Bindings) != 2 || len(p.Snapshot.APs) != 1 {
		t.Fatalf("invalid projection: %+v %v", p, err)
	}
	b := p.Snapshot.Bindings[0]
	if b.MAC != "02:00:00:00:00:10" || b.AP != "AP-1" || b.Device != c.Host || !b.At.Equal(at) || !p.Snapshot.APs[0].At.Equal(at.Add(-time.Hour)) {
		t.Fatalf("binding: %+v", b)
	}
	steps := []observation.Step{
		{At: at, Successful: true, Dimensions: map[evidence.Dimension]evidence.Status{"clients": evidence.StatusComplete}},
		{At: at.Add(-time.Hour), Successful: true, Dimensions: map[evidence.Dimension]evidence.Status{"access_points": evidence.StatusComplete}},
	}
	if err := p.ValidateContext(t.Context(), c.Host, steps); err != nil {
		t.Fatal(err)
	}
	c.Outputs = append(c.Outputs, c.Outputs[0])
	p, err = Project(t.Context(), c)
	if err != nil || p.Steps["clients"] != 3 || p.ValidateContext(t.Context(), c.Host, steps) == nil {
		t.Fatal("duplicate command lost receipt position")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if p, err := Project(ctx, c); !errors.Is(err, context.Canceled) || len(p.Snapshot.Bindings) != 0 {
		t.Fatal("cancelled projection published bindings")
	}
}
