package inspect

import (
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
	root := tb.TempDir()
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	batch := environment.Collection{Module: "wireless", ID: "stations", Started: at, Finished: at}
	path, err := environment.Path(root, "lab")
	if err != nil {
		tb.Fatal(err)
	}
	r := &Reader{Environment: "lab", Path: path}
	for i, raw := range tables {
		at = at.Add(skew)
		batch.Finished = at
		d := device.Device{ID: fmt.Sprintf("ac%d", i), Platform: h3c.Platform, Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})}
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: h3c.CommandClients, Raw: raw, RecordedAt: at}}}
		receipt := ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{clients}, c, cache.SourceCollected, nil)
		batch.Devices = append(batch.Devices, environment.Member{Device: d, Capture: c, Receipt: receipt})
		r.Devices = append(r.Devices, d)
	}
	if err := environment.Publish(tb.Context(), root, "lab", batch); err != nil {
		tb.Fatal(err)
	}
	return r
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
