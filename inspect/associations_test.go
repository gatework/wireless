package inspect

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless/diagnose"
	"github.com/gatework/wireless/vendors/h3c"
)

func stationTable(rows ...string) string {
	return fmt.Sprintf("Total number of clients: %d\n", len(rows)) + strings.Join(rows, "")
}

func stationRow(mac, ip string) string {
	return " MAC address : " + mac + "\n IPv4 address : " + ip + "\n AP name : AP-1\n Radio ID : 1\n"
}

func stationReader(tb testing.TB, tables ...string) *Reader {
	tb.Helper()
	return stationReaderAt(tb, 0, tables...)
}

func stationReaderAt(tb testing.TB, skew time.Duration, tables ...string) *Reader {
	tb.Helper()
	samples := make([]stationSample, len(tables))
	for i, raw := range tables {
		samples[i].clients = raw
	}
	return stationSamples(tb, skew, samples...)
}

type stationSample struct {
	clients, aps  string
	apDelay       time.Duration
	reused        bool
	reusedClients bool
}

func stationSamples(tb testing.TB, skew time.Duration, samples ...stationSample) *Reader {
	tb.Helper()
	return publishStations(tb, tb.TempDir(), "stations", stationTime(), skew, samples...)
}

func stationTime() time.Time {
	return time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
}

func publishStations(tb testing.TB, root, id string, at time.Time, skew time.Duration, samples ...stationSample) *Reader {
	tb.Helper()
	batch := environment.Collection{Module: "wireless", ID: id, Started: at, Finished: at}
	path, err := environment.Path(root, "lab")
	if err != nil {
		tb.Fatal(err)
	}
	r := &Reader{Environment: "lab", Path: path, Models: diagnose.DefaultOptions()}
	for i, sample := range samples {
		at = at.Add(skew)
		d := device.Device{ID: fmt.Sprintf("ac%d", i), Platform: h3c.Platform, Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})}
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: h3c.CommandClients, Raw: sample.clients, RecordedAt: at}}}
		dims := []evidence.Dimension{clients}
		if sample.aps != "" {
			dims = append(dims, aps)
			c.Outputs = append(c.Outputs, capture.Output{
				Command: h3c.CommandAccessPoints, Raw: sample.aps, RecordedAt: at.Add(sample.apDelay),
			})
		}
		if last := c.RecordedAt(); last.After(batch.Finished) {
			batch.Finished = last
		}
		receipt := ops.Receipt(d, h3c.New(h3c.Options{}), dims, c, cache.SourceCollected, nil)
		if sample.reused {
			receipt.Dimensions[1].Source = cache.SourceReused
			receipt.Dimensions[1].Commands[0].Source = cache.SourceReused
		}
		if sample.reusedClients {
			receipt.Dimensions[0].Source = cache.SourceReused
			receipt.Dimensions[0].Commands[0].Source = cache.SourceReused
		}
		batch.Devices = append(batch.Devices, environment.Member{Device: d, Capture: c, Receipt: receipt})
		r.Devices = append(r.Devices, d)
	}
	if err := environment.Publish(tb.Context(), root, "lab", batch); err != nil {
		tb.Fatal(err)
	}
	return r
}

func tunnelSample(t *testing.T, role string) stationSample {
	t.Helper()
	const state = "State                         : Run"
	return stationSample{
		clients: sessionFixture(t, "clients"),
		aps:     strings.Replace(sessionFixture(t, "aps"), state, state+"\nBackup type: "+role, 1),
	}
}

func TestAssociationsReconcileBeforePagination(t *testing.T) {
	t.Parallel()
	r := stationSamples(t, 0, tunnelSample(t, "Master"), tunnelSample(t, "Backup"))
	master, backup := cache.DeviceKey(r.Devices[0], ""), cache.DeviceKey(r.Devices[1], "")
	want := []string{
		environment.ObservationID("stations", master, 0), environment.ObservationID("stations", backup, 0),
		environment.ObservationID("stations", master, 1), environment.ObservationID("stations", backup, 1),
	}
	for _, target := range []string{authStation, "192.0.2.10"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			q := Query{CollectionID: "stations", Target: target, Limit: 1}
			p, err := r.Associations(t.Context(), q)
			if err != nil || p.Total != 1 || len(p.Rows) != 1 || p.NextOffset != 0 || len(p.Gaps) != 0 {
				t.Fatalf("unexpected association page: %+v %v", p, err)
			}
			assertProjection(t, p)
			row := p.Rows[0]
			if row.Object.DeviceKey != master || row.Signal == nil || *row.Signal != 42 ||
				!slices.Equal(row.EvidenceRefs, want) || len(p.Observations) != 4 {
				t.Fatalf("missing master or supporting references: %+v", p)
			}
			d, err := r.Diagnose(t.Context(), q)
			if err != nil || len(d.Rows) != 1 || !d.Rows[0].Unique || !slices.Equal(d.Rows[0].Association.EvidenceRefs, want) {
				t.Fatalf("diagnosis did not confirm the master: %+v %v", d, err)
			}
			assertProjection(t, d)
			for _, id := range want {
				var count int
				for _, ref := range d.Observations {
					if ref.ID == id {
						count++
					}
				}
				if count != 1 || !slices.Contains(d.Rows[0].EvidenceRefs, id) {
					t.Fatalf("inconsistent evidence %s: %+v", id, d)
				}
			}
			q.Offset = 1
			tail, err := r.Associations(t.Context(), q)
			if err != nil || tail.Total != 1 || len(tail.Rows) != 0 || !slices.Equal(tail.Observations, p.Observations) {
				t.Fatalf("pagination changed evidence: %+v %v", tail, err)
			}
		})
	}
}

func TestAssociationsPreserveOtherIPClaims(t *testing.T) {
	t.Parallel()
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	master.clients = strings.ReplaceAll(master.clients, "192.0.2.11", "192.0.2.10")
	backup.clients = strings.ReplaceAll(backup.clients, "0600-5e10-0002", "0600-5e10-0003")
	r := stationSamples(t, 0, backup, master)
	q := Query{CollectionID: "stations", Target: "192.0.2.10", Limit: 1}
	for i, mac := range []string{"02:00:5e:10:00:01", "06:00:5e:10:00:02"} {
		q.Offset = i
		p, err := r.Diagnose(t.Context(), q)
		if err != nil || p.Total != 2 || len(p.Rows) != 1 || p.Rows[0].Unique ||
			!slices.Contains(p.Gaps, "ambiguous_association") || len(p.Observations) != 4 {
			t.Fatalf("lost independent IP claim: %+v %v", p, err)
		}
		row := p.Rows[0].Association
		if row.Object.MAC != mac || row.Object.DeviceKey != cache.DeviceKey(r.Devices[1], "") ||
			len(row.EvidenceRefs) != []int{4, 1}[i] {
			t.Fatalf("incorrect paged claim: %+v", row)
		}
	}
}

func TestAssociationsKeepUnprovenReplicas(t *testing.T) {
	t.Parallel()
	master := tunnelSample(t, "Master")
	backup := tunnelSample(t, "Backup")
	change := func(old, replacement string) stationSample {
		return stationSample{clients: strings.Replace(backup.clients, old, replacement, 1), aps: backup.aps}
	}
	for _, tc := range []struct {
		name   string
		second stationSample
	}{
		{name: "missing AP table", second: stationSample{clients: backup.clients}},
		{name: "partial AP table", second: stationSample{clients: backup.clients,
			aps: strings.Replace(backup.aps, "Total number of APs: 2", "Total number of APs: 10", 1)}},
		{name: "both masters", second: master},
		{name: "reused AP table", second: stationSample{clients: backup.clients, aps: backup.aps, reused: true}},
		{name: "stale AP", second: stationSample{clients: backup.clients, aps: backup.aps, apDelay: 3 * time.Minute}},
		{name: "different SSID", second: change("Corp", "Guest")},
		{name: "different channel", second: change(": 44", ": 48")},
		{name: "different cipher", second: change("CCMP", "TKIP")},
		{name: "different security mode", second: change("RSN", "WPA")},
		{name: "different AKM", second: change("802.1X", "PSK")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := stationSamples(t, 0, master, tc.second)
			q := Query{CollectionID: "stations", Target: authStation, Limit: 1}
			p, err := r.Diagnose(t.Context(), q)
			if err != nil || p.Total != 2 || len(p.Rows) != 1 || p.NextOffset != 1 || p.Rows[0].Unique ||
				!slices.Equal(p.Gaps, []string{"ambiguous_association"}) || len(p.Observations) != 2 {
				t.Fatalf("insufficient evidence changed candidates: %+v %v", p, err)
			}
		})
	}
}

func TestAssociationsRespectTunnelScope(t *testing.T) {
	t.Parallel()
	backup := tunnelSample(t, "Backup")
	// A third claim can share the MAC but not the selected IPv4 address.
	other := stationSample{clients: strings.ReplaceAll(backup.clients, "192.0.2.10", "192.0.2.99")}
	r := stationSamples(t, 0, backup, tunnelSample(t, "Master"), other)
	q := Query{CollectionID: "stations", Target: "192.0.2.10"}
	p, err := r.Associations(t.Context(), q)
	if err != nil || p.Total != 3 || !slices.Contains(p.Gaps, "ambiguous_association") {
		t.Fatalf("lost competing controller: %+v %v", p, err)
	}
	r.Authorize = func(d device.Device) bool { return d.ID == r.Devices[0].ID }
	p, err = r.Associations(t.Context(), q)
	if err != nil || p.Total != 1 || len(p.Rows) != 1 || len(p.Observations) != 1 ||
		p.Rows[0].Object.DeviceKey != cache.DeviceKey(r.Devices[0], "") || len(p.Rows[0].EvidenceRefs) != 1 {
		t.Fatalf("backup-only scope changed: %+v %v", p, err)
	}
}

func TestAssociationsKeepCompetingAPClaim(t *testing.T) {
	t.Parallel()
	master := tunnelSample(t, "Master")
	r := stationSamples(t, 0, master, tunnelSample(t, "Backup"), stationSample{
		clients: stationTable(stationRow("0200-0000-0010", "192.0.2.99")),
		aps:     master.aps,
	})
	q := Query{CollectionID: "stations", Target: authStation}
	p, err := r.Associations(t.Context(), q)
	if err != nil || p.Total != 2 || !slices.Contains(p.Gaps, "ambiguous_association") || len(p.Observations) != 3 {
		t.Fatalf("ignored competing AP: %+v %v", p, err)
	}
	r.Authorize = func(d device.Device) bool { return d.ID != r.Devices[2].ID }
	p, err = r.Associations(t.Context(), q)
	if err != nil || p.Total != 1 || len(p.Gaps) != 0 || len(p.Observations) != 4 {
		t.Fatalf("out-of-scope evidence affected pairing: %+v %v", p, err)
	}
}

func TestReusedAPCanBlockButNotProveAssociation(t *testing.T) {
	t.Parallel()
	master := tunnelSample(t, "Master")
	r := stationSamples(t, 0, master, tunnelSample(t, "Backup"), stationSample{
		clients: stationTable(stationRow("0200-0000-0010", "192.0.2.99")), aps: master.aps, reused: true,
	})
	inventory, err := r.AccessPoints(t.Context(), Query{CollectionID: "stations"})
	if err != nil || inventory.Total != 6 {
		t.Fatalf("AP conflict not present: %+v %v", inventory, err)
	}
	q := Query{CollectionID: "stations", Target: "192.0.2.10", Limit: 1}
	for name, read := range map[string]func(context.Context, Query) (Page[Client], error){
		"list": r.Clients, "associations": r.Associations,
	} {
		p, err := read(t.Context(), q)
		if err != nil || p.Total != 2 || p.NextOffset != 1 || len(p.Observations) != 3 {
			t.Errorf("%s ignored competing AP: total=%d observations=%d err=%v", name, p.Total, len(p.Observations), err)
		}
	}
	d, err := r.Diagnose(t.Context(), q)
	if err != nil || d.Total != 2 || len(d.Rows) != 1 || d.Rows[0].Unique || !slices.Contains(d.Gaps, "ambiguous_association") {
		t.Errorf("incorrect uniqueness: total=%d gaps=%v err=%v", d.Total, d.Gaps, err)
	}
	r.Authorize = func(d device.Device) bool { return d.ID != "ac2" }
	d, err = r.Diagnose(t.Context(), q)
	if err != nil || d.Total != 1 || len(d.Rows) != 1 || !d.Rows[0].Unique {
		t.Fatalf("unauthorized third-party evidence affected diagnosis: %+v %v", d, err)
	}
}

func TestAssociationsExpandEveryIPClaimInOrder(t *testing.T) {
	t.Parallel()
	const a, b, unrelated = "0200-0000-0010", "0200-0000-0020", "0200-0000-0030"
	// Either device can sort first. In both orders a later IP claim reveals a
	// competing association on a controller that was already scanned.
	r := stationReader(t,
		stationTable(stationRow(a, "192.0.2.10"), stationRow(b, "192.0.2.21"), stationRow(unrelated, "192.0.2.30")),
		stationTable(stationRow(a, "192.0.2.11"), stationRow(b, "192.0.2.10")),
	)
	keys := []string{cache.DeviceKey(r.Devices[0], ""), cache.DeviceKey(r.Devices[1], "")}
	slices.Sort(keys)
	q := Query{CollectionID: "stations", Target: "192.0.2.10", Limit: 1}
	for i := range 4 {
		q.Offset = i
		p, err := r.Associations(t.Context(), q)
		if err != nil || p.Total != 4 || len(p.Rows) != 1 || !slices.Contains(p.Gaps, "ambiguous_association") {
			t.Fatalf("page %d: %+v, %v", i, p, err)
		}
		want := []string{"02:00:00:00:00:10", "02:00:00:00:00:20"}[i%2]
		row := p.Rows[0]
		if row.Object.DeviceKey != keys[i/2] || row.Object.MAC != want || len(row.EvidenceRefs) != 1 ||
			row.EvidenceRefs[0] != environment.ObservationID("stations", keys[i/2], 0) {
			t.Fatalf("wrong identity at offset %d: %+v", i, row)
		}
	}
	q.Offset = 0
	for _, target := range []string{"192.0.2.10", a} {
		q.Target = target
		p, err := r.Diagnose(t.Context(), q)
		if err != nil || len(p.Rows) != 1 || p.Rows[0].Unique || !slices.Contains(p.Gaps, "ambiguous_association") || p.NextOffset != 1 {
			t.Fatalf("diagnosis selected an ambiguous station: %+v, %v", p, err)
		}
	}
}

func TestAssociationsKeepSameControllerConflicts(t *testing.T) {
	t.Parallel()
	const a = "0200-0000-0010"
	r := stationReader(t, stationTable(stationRow(a, "192.0.2.11"), stationRow(a, "192.0.2.10")))
	q := Query{CollectionID: "stations", Target: "192.0.2.10"}
	p, err := r.Associations(t.Context(), q)
	if err != nil || p.Total != 2 || len(p.Rows) != 2 || !slices.Contains(p.Gaps, "ambiguous_association") {
		t.Fatalf("missing same-AC conflict: %+v, %v", p, err)
	}
}

func TestAmbiguousClientTableRetainsRawEvidence(t *testing.T) {
	t.Parallel()
	const a, b = "0200-0000-0010", "0200-0000-0020"
	table := stationTable(stationRow(a, "192.0.2.11"), stationRow(a, "192.0.2.10"), stationRow(b, "192.0.2.12"))
	r := stationReader(t, table)
	key := cache.DeviceKey(r.Devices[0], "")
	want := []string{environment.ObservationID("stations", key, 0)}
	q := Query{CollectionID: "stations", Target: a, Limit: 1, Offset: 1}
	for name, read := range map[string]func(context.Context, Query) (Page[Client], error){
		"list": r.Clients, "associations": r.Associations,
	} {
		p, err := read(t.Context(), q)
		if err != nil || p.Total != 2 || len(p.Rows) != 1 || p.Rows[0].IPv4.String() != "192.0.2.10" ||
			!slices.Equal(p.Rows[0].EvidenceRefs, want) || !slices.Contains(p.Gaps, "ambiguous_clients") ||
			!slices.Contains(p.Gaps, "incomplete_clients") || len(p.Observations) != 1 || p.Observations[0].Status != evidence.StatusPartial {
			t.Errorf("%s lost ambiguous observations: %+v %v", name, p, err)
		}
	}
	q.Target, q.Offset = b, 0
	d, err := r.Diagnose(t.Context(), q)
	if err != nil || d.Total != 1 || len(d.Rows) != 1 || d.Rows[0].Unique ||
		!slices.Equal(d.Rows[0].EvidenceRefs, want) || !slices.Contains(d.Gaps, "ambiguous_clients") {
		t.Errorf("independent observation was lost or treated as proof: %+v %v", d, err)
	}
	q.DeviceKey, q.APKey = key, APKey(key, "AP-1")
	p, err := r.Clients(t.Context(), q)
	if err != nil || p.Total != 1 || len(p.Rows) != 1 || !slices.Equal(p.Rows[0].EvidenceRefs, want) {
		t.Errorf("independent station filtered out: %+v %v", p, err)
	}
	// A genuinely incomplete decode must still withhold its partial rows.
	incomplete := stationReader(t, strings.Replace(table, "clients: 3", "clients: 30", 1))
	p, err = incomplete.Clients(t.Context(), q)
	if err != nil || p.Total != 0 || !slices.Contains(p.Gaps, "incomplete_clients") {
		t.Fatalf("partial rows treated as complete: %+v %v", p, err)
	}
}

func BenchmarkAssociations(b *testing.B) {
	var rows []string
	for i := range 2000 {
		rows = append(rows, stationRow(fmt.Sprintf("0200-0000-%04x", i), fmt.Sprintf("198.51.%d.%d", i/250, i%250+1)))
	}
	r := stationReader(b, stationTable(rows...))
	for _, target := range []string{"02:00:00:00:00:10", "198.51.0.17"} {
		b.Run(target, func(b *testing.B) {
			q := Query{CollectionID: "stations", Target: target, Limit: 1}
			b.ReportAllocs()
			for b.Loop() {
				p, err := r.Associations(b.Context(), q)
				if err != nil || p.Total != 1 || len(p.Rows) != 1 {
					b.Fatal("incomplete page", err)
				}
			}
		})
	}
}

func TestAssociationsKeepCandidateWithoutInferringAcrossTimeGap(t *testing.T) {
	t.Parallel()
	r := stationReaderAt(t, 31*time.Minute, stationTable(stationRow("0200-0000-0010", "192.0.2.10")), stationTable(stationRow("0200-0000-0020", "192.0.2.11")))
	page, err := r.Diagnose(t.Context(), Query{CollectionID: "stations", Target: "192.0.2.10"})
	if err != nil || len(page.Rows) != 1 || page.Rows[0].Unique || !slices.Contains(page.Gaps, "observation_time_mismatch") {
		t.Fatal(page, err)
	}
}
