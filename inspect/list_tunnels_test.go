package inspect

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/store/environment"
)

// BenchmarkClientListIP includes both controllers' decoding and projection
// for a one-row page. Only one station in the second table owns the target.
func BenchmarkClientListIP(b *testing.B) {
	const hit = "192.0.2.51"
	var tables []string
	for ac := range 2 {
		var rows strings.Builder
		rows.WriteString("Total number of clients: 2000\n")
		for i := range 2000 {
			ip := "192.0.2.10"
			if ac == 1 && i == 1999 {
				ip = hit
			}
			rows.WriteString(stationRow(fmt.Sprintf("0200-%04x-%04x", ac+1, i), ip))
			rows.WriteString(" Username : station\n SSID : Corp\n Wireless mode : 802.11ax\n Channel bandwidth : 20MHz\n" +
				" AKM mode : 802.1X\n User authentication mode : 802.1X\n Cipher suite : CCMP\n Security mode : RSN\n Roam status : Intra-AC roam\n")
		}
		tables = append(tables, rows.String())
	}
	r := stationReader(b, tables...)
	for want, target := range []string{"192.0.2.99", hit} {
		b.Run(fmt.Sprintf("matches=%d", want), func(b *testing.B) {
			q := Query{CollectionID: "stations", Target: target, Limit: 1}
			b.ReportAllocs()
			for b.Loop() {
				p, err := r.Clients(b.Context(), q)
				if err != nil || p.Total != want || len(p.Rows) != want || len(p.Gaps) != 0 || len(p.Observations) != 2 {
					b.Fatalf("unexpected total=%d gaps=%v err=%v", p.Total, p.Gaps, err)
				}
			}
		})
	}
}

func TestAPListReconcilesBeforePaging(t *testing.T) {
	t.Parallel()
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	const idle = "State                         : Idle"
	for _, sample := range []*stationSample{&master, &backup} {
		sample.aps = strings.Replace(sample.aps, idle, idle+"\nBackup type: Idle", 1)
	}
	r := stationSamples(t, 0, master, backup)
	a, b := cache.DeviceKey(r.Devices[0], ""), cache.DeviceKey(r.Devices[1], "")
	for i, id := range []int{3, 5} {
		q := Query{CollectionID: "stations", Limit: 1, Offset: i}
		p, err := r.AccessPoints(t.Context(), q)
		if err != nil || p.Total != 2 || len(p.Rows) != 1 || p.NextOffset != 1-i ||
			len(p.Observations) != 4 || len(p.Gaps) != 0 {
			t.Fatalf("AP page %d: %+v, %v", i, p, err)
		}
		row := p.Rows[0]
		want := []string{environment.ObservationID("stations", a, 1), environment.ObservationID("stations", a, 0),
			environment.ObservationID("stations", b, 1)}
		if row.Object.DeviceKey != a || row.APID != id || row.Clients == nil || *row.Clients != 1-i ||
			row.Radios != 2*(1-i) || !slices.Equal(row.EvidenceRefs, want) {
			t.Fatalf("missing local counts or supporting evidence: %+v", row)
		}
		assertProjection(t, p)
	}
	q := Query{CollectionID: "stations", DeviceKey: b, APKey: APKey(b, "AP-1F-01")}
	p, err := r.AccessPoints(t.Context(), q)
	if err != nil || p.Total != 1 || len(p.Rows) != 1 || p.Rows[0].Object.DeviceKey != b ||
		len(p.Rows[0].EvidenceRefs) != 2 || len(p.Observations) != 2 {
		t.Fatalf("lost physical AP: %+v, %v", p, err)
	}
}

func TestClientListReconcilesBeforeWeakFilterAndPaging(t *testing.T) {
	t.Parallel()
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	backup.clients = strings.Replace(backup.clients, ": 42", ": 5", 1)
	r := stationSamples(t, 0, backup, master)
	b, a := cache.DeviceKey(r.Devices[0], ""), cache.DeviceKey(r.Devices[1], "")
	want := []string{environment.ObservationID("stations", a, 0), environment.ObservationID("stations", b, 0),
		environment.ObservationID("stations", a, 1), environment.ObservationID("stations", b, 1)}
	// The other MAC names an AP absent from both inventories.
	var paired int
	for i, next := range []int{1, 2, 0} {
		q := Query{CollectionID: "stations", Limit: 1, Offset: i}
		p, err := r.Clients(t.Context(), q)
		if err != nil || p.Total != 3 || len(p.Rows) != 1 || p.NextOffset != next ||
			len(p.Gaps) != 0 || len(p.Observations) != 4 {
			t.Fatalf("station page %d: %+v, %v", i, p, err)
		}
		assertProjection(t, p)
		row := p.Rows[0]
		if row.Object.MAC == "02:00:5e:10:00:01" {
			paired++
			if row.Object.DeviceKey != a || !slices.Equal(row.EvidenceRefs, want) {
				t.Fatalf("missing master evidence: %+v", row)
			}
		} else if len(row.EvidenceRefs) != 1 {
			t.Fatalf("unpaired row got AP evidence: %+v", row)
		}
	}
	q := Query{CollectionID: "stations", Target: "192.0.2.10", Weak: true}
	p, err := r.Clients(t.Context(), q)
	if err != nil || paired != 1 || p.Total != 0 || len(p.Gaps) != 0 {
		t.Fatalf("weak backup reported: %+v, %v", p, err)
	}
	q.DeviceKey, q.APKey = b, APKey(b, "AP-1F-01")
	p, err = r.Clients(t.Context(), q)
	if err != nil || p.Total != 1 || len(p.Rows) != 1 || p.Rows[0].Object.DeviceKey != b ||
		len(p.Rows[0].EvidenceRefs) != 1 || len(p.Observations) != 1 {
		t.Fatalf("lost physical client: %+v, %v", p, err)
	}
	p, err = r.Clients(t.Context(), Query{CollectionID: "stations", Target: "192.0.2.99"})
	if err != nil || p.Total != 0 || len(p.Gaps) != 0 || len(p.Observations) != 2 {
		t.Fatalf("nonmatching target got optional AP evidence: %+v, %v", p, err)
	}
}

func TestClientListKeepsReusedObservations(t *testing.T) {
	t.Parallel()
	backup := tunnelSample(t, "Backup")
	backup.reusedClients = true
	r := stationSamples(t, 0, tunnelSample(t, "Master"), backup)
	p, err := r.Clients(t.Context(), Query{CollectionID: "stations", Target: authStation})
	if err != nil || p.Total != 2 || len(p.Observations) != 2 || len(p.Gaps) != 0 {
		t.Fatalf("reused station table affected pairing: %+v, %v", p, err)
	}
}

func TestClientListExactIPKeepsOtherMACClaims(t *testing.T) {
	t.Parallel()
	const second = "0200-0000-0020"
	station := func(mac string) string {
		return strings.Replace(stationRow(mac, "192.0.2.10"), "AP-1", "AP-1F-01", 1) +
			" SSID : Corp\n BSSID : 0200-5e20-0011\n"
	}
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	master.clients = stationTable(station(authStation), station(second))
	backup.clients = master.clients
	other := stationSample{clients: stationTable(stationRow(authStation, "192.0.2.99"))}
	empty := stationSample{clients: stationTable()}
	for _, samples := range [][]stationSample{{other, master, backup, empty}, {empty, backup, master, other}} {
		r := stationSamples(t, 0, samples...)
		q := Query{CollectionID: "stations", Target: "192.0.2.10"}
		p, err := r.Clients(t.Context(), q)
		if err != nil || p.Total != 3 || len(p.Rows) != 3 || len(p.Observations) != 6 || len(p.Gaps) != 0 {
			t.Fatalf("IP subset lost a competing claim: %+v %v", p, err)
		}
		for _, row := range p.Rows {
			want := 1
			if row.Object.MAC == "02:00:00:00:00:20" {
				want = 4
			}
			if len(row.EvidenceRefs) != want || row.IPv4.String() != q.Target {
				t.Fatalf("wrong proof for station: %+v", row)
			}
		}
	}
}

func TestClientListNeverPairsAmbiguousController(t *testing.T) {
	t.Parallel()
	backup := tunnelSample(t, "Backup")
	backup.clients = strings.Replace(backup.clients, "0600-5e10-0002", authStation, 1)
	r := stationSamples(t, 0, tunnelSample(t, "Master"), backup)
	q := Query{CollectionID: "stations", Target: "192.0.2.10"}
	p, err := r.Clients(t.Context(), q)
	if err != nil || p.Total != 2 || len(p.Observations) != 2 || !slices.Contains(p.Gaps, "ambiguous_clients") {
		t.Fatalf("IP filter concealed a same-controller conflict: %+v %v", p, err)
	}
	d, err := r.Diagnose(t.Context(), q)
	if err != nil || d.Total != 3 || !slices.Contains(d.Gaps, "ambiguous_association") {
		t.Fatalf("lost a same-MAC association: %+v %v", d, err)
	}
	for _, row := range d.Rows {
		if row.Unique || len(row.EvidenceRefs) != 1 {
			t.Fatalf("ambiguous row must retain just the original observation: %+v", row)
		}
	}
}

func TestListsKeepUnprovenReplicas(t *testing.T) {
	t.Parallel()
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	other := stationSample{clients: strings.ReplaceAll(master.clients, "192.0.2.10", "192.0.2.99"), aps: master.aps}
	reused := backup
	reused.reused = true
	for _, tc := range []struct {
		name    string
		samples []stationSample
	}{
		{"competing evidence", []stationSample{master, backup, other}},
		{"reused APs", []stationSample{master, reused}},
		{"missing APs", []stationSample{{clients: master.clients}, {clients: backup.clients}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := stationSamples(t, 0, tc.samples...)
			q := Query{CollectionID: "stations", Target: "192.0.2.10"}
			p, err := r.Clients(t.Context(), q)
			if err != nil || p.Total != 2 || len(p.Observations) != len(tc.samples) || len(p.Gaps) != 0 {
				t.Fatalf("inconclusive APs changed client coverage: %+v, %v", p, err)
			}
			if tc.samples[0].aps != "" {
				ap, err := r.AccessPoints(t.Context(), Query{CollectionID: "stations"})
				if err != nil || ap.Total != 2*len(tc.samples) {
					t.Fatalf("lost AP without proof: %+v, %v", ap, err)
				}
			}
		})
	}
}

func TestTunnelListPreservesWarningsOnUnrelatedController(t *testing.T) {
	t.Parallel()
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	other := stationTable(stationRow("0200-0000-0010", "192.0.2.20"))
	other = strings.Replace(other, "clients: 1", "clients: 2", 1)
	r := stationSamples(t, 0, master, backup, stationSample{clients: other})
	q := Query{CollectionID: "stations", Target: authStation}
	for _, read := range []func(context.Context, Query) (Page[Client], error){r.Clients, r.Associations} {
		p, err := read(t.Context(), q)
		if err != nil || !slices.Contains(p.Gaps, "decode_warning_clients") || p.Total != 1 || len(p.Rows) != 1 || len(p.Rows[0].EvidenceRefs) != 4 {
			t.Fatalf("unrelated count drift should stay visible without double-counting the verified pair, total=%d gaps=%v err=%v", p.Total, p.Gaps, err)
		}
	}
	// A warning on a participating table blocks suppression.
	backup.clients = strings.Replace(backup.clients, "clients: 2", "clients: 3", 1)
	p, err := stationSamples(t, 0, master, backup).Associations(t.Context(), q)
	if err != nil || p.Total != 2 || !slices.Contains(p.Gaps, "ambiguous_association") {
		t.Fatal("warning on the backup controller was ignored", p, err)
	}
}

func TestMatchAccessPointsResolvesOnlyVisibleInventory(t *testing.T) {
	t.Parallel()
	r := stationSamples(t, 0, tunnelSample(t, "Master"), tunnelSample(t, "Backup"))
	master, backup := cache.DeviceKey(r.Devices[0], ""), cache.DeviceKey(r.Devices[1], "")
	match := func(row AccessPoint) bool { return row.APID == 3 }
	q := Query{CollectionID: "stations", Limit: 1}
	p, err := r.MatchAccessPoints(t.Context(), q, match)
	if err != nil || len(p.Rows) != 1 || p.Total != 1 || p.Rows[0].Object.DeviceKey != master || len(p.Observations) != 2 || len(p.Rows[0].EvidenceRefs) != 2 || p.Rows[0].Clients != nil {
		t.Fatalf("fleet resolution: %+v %v", p, err)
	}
	for _, o := range p.Observations {
		if o.Dimension != aps {
			t.Fatalf("unexpected evidence: %v", o.Dimension)
		}
	}
	q.DeviceKey = backup
	p, err = r.MatchAccessPoints(t.Context(), q, match)
	if err != nil || len(p.Rows) != 1 || p.Rows[0].Object.DeviceKey != backup || len(p.Observations) != 1 {
		t.Fatalf("scoped backup: %+v %v", p, err)
	}
	q.DeviceKey = ""
	p, err = r.MatchAccessPoints(t.Context(), q, func(row AccessPoint) bool { return row.APID == 5 })
	if err != nil || p.Total != 2 || len(p.Rows) != 1 || p.NextOffset != 1 {
		t.Fatalf("unpaired registrations before paging: %+v %v", p, err)
	}
	if _, err := r.MatchAccessPoints(t.Context(), q, nil); !errors.Is(err, ErrQuery) {
		t.Fatalf("nil matcher: %v", err)
	}
}
