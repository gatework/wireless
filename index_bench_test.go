package wireless_test

import (
	"fmt"
	"iter"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/wireless"
)

// All controllers use the same AP names. MACs, addresses and users are
// unique, with a matching authentication record for every station.
func benchmarkControllers() []*wireless.Snapshot {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	snapshots := make([]*wireless.Snapshot, 4)
	for i := range snapshots {
		s := wireless.NewSnapshot(wireless.Controller{Host: fmt.Sprintf("192.0.2.%d", i+1)}, at)
		aps := make([]wireless.AccessPoint, 20)
		for j := range aps {
			aps[j] = wireless.AccessPoint{Name: fmt.Sprintf("AP-%d", j), ID: j + 1, Radios: []wireless.Radio{{ID: 1, Up: true}}}
		}
		clients := make([]wireless.Client, 500)
		sessions := make([]wireless.AuthSession, len(clients))
		for j := range clients {
			m := wireless.MAC{2, byte(i), 0, 0, byte(j >> 8), byte(j & 255)}
			ap := aps[j%len(aps)]
			user := fmt.Sprintf("u-%d-%03d", i, j)
			ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::%x", i+1, j+1))
			clients[j] = wireless.Client{MAC: m, Username: user, APName: ap.Name, APID: ap.ID, RadioID: 1, IPv6: ip, UserAuth: "802.1x"}
			sessions[j] = wireless.AuthSession{Kind: wireless.AuthDot1X, MAC: m, Username: user, APName: ap.Name, IPv6: ip}
		}
		s.Clients = observation(wireless.DimensionClients, clients...)
		s.Dot1X = observation(wireless.DimensionDot1X, sessions...)
		s.AccessPoints = observation(wireless.DimensionAccessPoints, aps...)
		s.Clients.ObservedAt, s.Dot1X.ObservedAt, s.AccessPoints.ObservedAt = at, at, at
		snapshots[i] = s
	}
	return snapshots
}

func BenchmarkIndex(b *testing.B) {
	snapshots := benchmarkControllers()
	b.Run("Build", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			wireless.NewIndex(snapshots...)
		}
	})
	ix := wireless.NewIndex(snapshots...)
	last := snapshots[3].Clients.Facts[499]
	for _, tc := range []struct{ name, text string }{{"MAC", last.MAC.String()}, {"Username", last.Username}} {
		q, err := wireless.ParseQuery(tc.text)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("Find/"+tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if len(ix.Find(q).Clients) != 1 {
					b.Fatal("expected one client")
				}
			}
		})
		b.Run("Resolve/"+tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if len(ix.Resolve(q)) != 1 {
					b.Fatal("expected one target")
				}
			}
		})
	}
}

func BenchmarkRadioAssociations(b *testing.B) {
	snapshots := benchmarkControllers()
	for _, s := range snapshots {
		for _, c := range s.Clients.Facts {
			s.Conflicts.Facts = append(s.Conflicts.Facts, wireless.IPConflict{NewMAC: c.MAC}, wireless.IPConflict{OldMAC: c.MAC})
		}
	}
	ix := wireless.NewIndex(snapshots...)
	for _, path := range []struct {
		name    string
		clients func(string) iter.Seq[wireless.ClientView]
	}{
		{"Full", ix.ClientsOn},
		{"Serving", ix.AssociationsOn},
	} {
		b.Run(path.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				n := 0
				for v := range path.clients(snapshots[3].Controller.Host) {
					if v.Radio != nil && v.RadioLoad.Clients == 25 {
						n++
					}
				}
				if n != 500 {
					b.Fatal("incorrect association count", n)
				}
			}
		})
	}
}
