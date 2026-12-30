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

// Exercise address and controller lookups on a complete sweep, including
// addresses shared across controllers and a broad station selector.
func BenchmarkStationIndex(b *testing.B) {
	snapshots := benchmarkControllers()
	for _, s := range snapshots {
		for j := range s.Clients.Facts {
			ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(j%250 + 1)})
			s.Clients.Facts[j].IPv4 = ip
			s.Dot1X.Facts[j].IPv4 = ip
		}
	}
	b.Run("BuildIPv4", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			wireless.NewIndex(snapshots...)
		}
	})
	ix := wireless.NewIndex(snapshots...)
	q, err := wireless.ParseQuery("192.0.2.0/24")
	if err != nil {
		b.Fatal(err)
	}
	b.Run("ResolveSubnet", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if targets := ix.Resolve(q); len(targets) != 2000 || targets[0].Ambiguous {
				b.Fatal("incorrect subnet resolution")
			}
		}
	})
}

func BenchmarkSnapshotLookup(b *testing.B) {
	snaps := make([]*wireless.Snapshot, 200)
	for i := range snaps {
		host := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}).String()
		snaps[i] = wireless.NewSnapshot(wireless.Controller{Host: host}, time.Time{})
	}
	ix := wireless.NewIndex(snaps...)
	b.ReportAllocs()
	for b.Loop() {
		for _, snap := range snaps {
			if got, ok := ix.Snapshot(snap.Controller.Host); !ok || got != snap {
				b.Fatal("missing controller")
			}
		}
	}
}

// Each radio has its own station addresses. Limit the input to the
// three documentation prefixes so no real endpoints are needed.
func BenchmarkDistinctIPv4(b *testing.B) {
	prefixes := [][3]byte{{192, 0, 2}, {198, 51, 100}, {203, 0, 113}}
	snaps := benchmarkControllers()[:len(prefixes)]
	for i, s := range snaps {
		s.Clients.Facts = s.Clients.Facts[:250]
		s.Dot1X.Facts = s.Dot1X.Facts[:250]
		p := prefixes[i]
		for j := range s.Clients.Facts {
			ip := netip.AddrFrom4([4]byte{p[0], p[1], p[2], byte(j + 1)})
			s.Clients.Facts[j].IPv4, s.Dot1X.Facts[j].IPv4 = ip, ip
		}
	}
	b.ReportAllocs()
	for b.Loop() {
		wireless.NewIndex(snaps...)
	}
}

// Two controllers serve their own APs and mirror the first dozen APs.
// A non-empty standby table exercises the station matching pass too.
func BenchmarkReconcileTunnels(b *testing.B) {
	a, standby := tunnelSnapshots()
	for _, s := range []*wireless.Snapshot{a, standby} {
		template := s.AccessPoints.Facts[0]
		s.AccessPoints.Facts = nil
		for i := range 450 {
			ap := template
			n := i
			if s == standby && i >= 12 {
				n += 450
				ap.TunnelRole = wireless.TunnelMaster
			}
			ap.Name, ap.Serial = fmt.Sprintf("lab-%d", n), fmt.Sprintf("SN%08d", n)
			ap.MAC, ap.ID = wireless.MAC{2, 0, 0, 1, byte(n >> 8), byte(n)}, i+template.ID
			s.AccessPoints.Facts = append(s.AccessPoints.Facts, ap)
		}
		client := s.Clients.Facts[0]
		s.Clients.Facts = nil
		for i := range 600 {
			c := client
			ap := s.AccessPoints.Facts[i%12]
			c.MAC = wireless.MAC{2, 0, 0, 2, byte(i >> 8), byte(i)}
			c.APName, c.APID, c.BSSID = ap.Name, ap.ID, ap.MAC
			s.Clients.Facts = append(s.Clients.Facts, c)
		}
	}
	snaps := []*wireless.Snapshot{a, standby}
	b.ReportAllocs()
	for b.Loop() {
		got := wireless.ReconcileTunnels(snaps).Totals()
		if got.APs != 888 || got.ClientReplicas != 600 {
			b.Fatal(got)
		}
	}
}
