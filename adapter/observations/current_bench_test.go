package observations_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/vendors/h3c"
)

// BenchmarkCurrent replays a client watch over an earlier AP sweep.
// Use small bodies to isolate selection and member verification from parsing.
func BenchmarkCurrent(b *testing.B) {
	for _, size := range []int{1, 12} {
		b.Run(fmt.Sprintf("controllers=%d", size), func(b *testing.B) {
			root := b.TempDir()
			sweep := environment.Collection{ID: "sweep", Module: "wireless", Started: epoch, Finished: epoch}
			at := epoch.Add(time.Minute)
			watch := environment.Collection{ID: "watch", Module: "wireless", Started: at, Finished: at}
			addr := netip.MustParseAddr("192.0.2.1")
			for i := range size {
				d := device.Device{ID: fmt.Sprintf("ac-%d", i), Mgmt: addr, Platform: h3c.Platform}
				addr = addr.Next()
				sweep.Devices = append(sweep.Devices, member(d, epoch, wireless.DimensionAccessPoints))
				watch.Devices = append(watch.Devices, member(d, at, wireless.DimensionClients))
			}
			for _, run := range []environment.Collection{sweep, watch} {
				if err := environment.Publish(b.Context(), root, "lab", run); err != nil {
					b.Fatal(err)
				}
			}
			path, err := environment.Path(root, "lab")
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				rows, err := observations.Current(b.Context(), path, nil, nil)
				if err != nil || len(rows) != size {
					b.Fatalf("controllers = %d, err = %v", len(rows), err)
				}
				for i := range rows {
					if len(rows[i].Capture.Outputs) != 2 || !rows[i].PublishedAt.Equal(at) {
						b.Fatal("incorrect composite")
					}
				}
			}
		})
	}
}
