package associations_test

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/associations"
	"github.com/gatework/wireless/vendors/h3c"
)

// Include the entire SQLite read, command verification, decoding and join for
// an address with competing claims on many APs of the same controller.
func BenchmarkAssociationReplay(b *testing.B) {
	const clients, aps = 2000, 32
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	at := time.Unix(1_700_000_000, 0)
	var raw, auth strings.Builder
	fmt.Fprintf(&auth, "Total connections: %d\n", clients)
	fmt.Fprintf(&raw, "Total number of clients: %d\n", clients)
	for i := range clients {
		fmt.Fprintf(&auth, "User MAC address: 0200-5e10-%04x\nAP name: ap-%d\nRadio ID: 1\nSSID: staff\nAuthorization VLAN: 120\n", i, i%aps)
		addr := "192.0.2.11"
		if i < aps {
			addr = "192.0.2.10"
		}
		fmt.Fprintf(&raw, "MAC address: 0200-5e10-%04x\nIPv4 address: %s\nSSID: staff\nAP name: ap-%d\nRadio ID: 1\n", i, addr, i%aps)
	}
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
		{Command: h3c.CommandClients, RecordedAt: at, Raw: raw.String()},
		{Command: h3c.CommandDot1X, RecordedAt: at, Raw: auth.String()},
	}}
	v := h3c.New(h3c.Options{})
	m := environment.Member{Device: d, Capture: c, Receipt: ops.Receipt(d, v, []evidence.Dimension{wireless.DimensionClients, wireless.DimensionDot1X}, c, cache.SourceCollected, nil)}
	ref := m.SourceObservation("one", v.Clients(b.Context(), c).Sources)
	for i := range aps {
		m.Locations = append(m.Locations, environment.Location{DeviceKey: m.Receipt.DeviceKey(), ObservationID: ref,
			Subject: "192.0.2.10", Kind: "wireless_association", Location: fmt.Sprintf("ap-%d", i), ObservedAt: at})
	}
	root := b.TempDir()
	run := environment.Collection{ID: "one", Module: "wireless", Started: at, Finished: at, Devices: []environment.Member{m}}
	if err := environment.Publish(b.Context(), root, "test", run); err != nil {
		b.Fatal(err)
	}
	path, err := environment.Path(root, "test")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		r, err := associations.Read(b.Context(), path, run.ID, "192.0.2.10", device.Selector{})
		if err != nil || len(r.Candidates) != aps {
			b.Fatalf("candidates=%d err=%v", len(r.Candidates), err)
		}
		for _, c := range r.Candidates {
			if len(c.Stations) != 1 || len(c.Stations[0].Sessions) != 1 {
				b.Fatal("incorrect match count", len(c.Stations))
			}
		}
	}
}
