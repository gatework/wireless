package operator

import (
	"testing"

	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/wireless"
)

// BenchmarkModelPage isolates projection costs from reading and decoding a capture.
func BenchmarkModelPage(b *testing.B) {
	var s wireless.Snapshot
	for i := range 10000 {
		s.Clients.Facts = append(s.Clients.Facts, wireless.Client{MAC: wireless.MAC{2, 0, 0, 0, byte(i >> 8 & 255), byte(i & 255)}, APName: "AP-A", RadioID: 1})
	}
	req := replay.Request{DeviceKey: "ac1", Table: "clients", Limit: 10, Offset: 9950}
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		var page replay.Page[wirelessRow]
		if err := projectRows(ctx, req, &s, wirelessRow{}, &page); err != nil || len(page.Rows) != 10 || page.Total != 10000 {
			b.Fatal(err, page.Total)
		}
	}
}
