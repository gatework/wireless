package health_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

// BenchmarkFleet includes construction of the immutable index in every run,
// just like the CLI's inspection of a freshly decoded fleet.
func BenchmarkFleet(b *testing.B) {
	for _, size := range []struct{ controllers, clients, conflicts int }{
		{1, 10, 0}, {4, 500, 2000},
	} {
		name := fmt.Sprintf("%dAC_%dclients_%dconflicts", size.controllers, size.clients, size.conflicts)
		b.Run(name, func(b *testing.B) {
			in, err := health.New(assess.Policy{}, nil, options())
			if err != nil {
				b.Fatal(err)
			}
			snapshots := make([]*wireless.Snapshot, size.controllers)
			for i := range snapshots {
				snapshots[i] = fleetMember(i, size.clients, size.conflicts)
			}
			b.ReportAllocs()
			for b.Loop() {
				report, err := in.Run(b.Context(), wireless.NewIndex(snapshots...), nil)
				if err != nil || len(report.Controllers) != size.controllers {
					b.Fatalf("inspection: %v, got %d controllers", err, len(report.Controllers))
				}
			}
		})
	}
}

func fleetMember(id, clients, conflicts int) *wireless.Snapshot {
	s := rfSnapshot()
	s.Controller.Host = fmt.Sprintf("198.51.100.%d", id+1)
	s.Clients.Facts = make([]wireless.Client, clients)
	s.Dot1X = complete[wireless.AuthSession](wireless.DimensionDot1X)
	s.MAC = complete[wireless.AuthSession](wireless.DimensionMAC)
	for i := range s.Clients.Facts {
		s.Clients.Facts[i] = wireless.Client{
			MAC:    wireless.MAC{2, byte(id), 0, 0, byte(i >> 8), byte(i)},
			APName: s.AccessPoints.Facts[i%len(s.AccessPoints.Facts)].Name, RadioID: i%2 + 1,
			Online: time.Hour, RSSI: 18 + i%25, SSID: "Guest", AKM: wireless.AKMNone,
		}
	}
	s.Conflicts = complete[wireless.IPConflict](wireless.DimensionConflicts)
	for i := range conflicts {
		s.Conflicts.Facts = append(s.Conflicts.Facts, wireless.IPConflict{
			At: s.CollectedAt, IP: netip.AddrFrom4([4]byte{192, 0, 2, byte(i%250 + 1)}),
			NewMAC: s.Clients.Facts[i%clients].MAC, OldMAC: s.Clients.Facts[(i+1)%clients].MAC,
		})
	}
	return s
}
