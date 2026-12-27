package operator

import (
	"fmt"
	"testing"

	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/wireless"
)

func BenchmarkClientPage(b *testing.B) {
	snap := &wireless.Snapshot{}
	for i := range 20000 {
		snap.Clients.Facts = append(snap.Clients.Facts, wireless.Client{MAC: wireless.MAC{2, 0, 0, 0, byte(i >> 8), byte(i)}, APName: fmt.Sprint("AP", i%200), RSSI: 25})
	}
	req := replay.Request{DeviceKey: "ac", Table: "clients", Limit: 50, Offset: 10000}
	b.ReportAllocs()
	for b.Loop() {
		var page replay.Page[wirelessRow]
		if err := projectRows(b.Context(), req, snap, wirelessRow{}, &page); err != nil || page.Total != 20000 || len(page.Rows) != 50 {
			b.Fatal("page incomplete", err)
		}
	}
}
