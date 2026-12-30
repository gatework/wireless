package workflow_test

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

// Exercise the CLI's live collection path up to the export callback with
// a synthetic controller and a real, temporary snapshot store.
func BenchmarkCollectLive(b *testing.B) {
	targets := acs(1)
	d := targets[0]
	store, err := snapshot.Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	var body strings.Builder
	body.WriteString(h3c.CommandClients + "\nTotal number of clients: 1000\n")
	for i := range 1000 {
		mac := wireless.MAC{2, 0, 0x5e, 0x10, byte(i >> 8), byte(i)}
		body.WriteString("MAC address: " + mac.H3C() + "\nAP name: lab\nRadio ID: 1\nSSID: staff\nRSSI: 32\n")
	}
	body.WriteString("<AC-1>")
	ac := &controller{answers: map[string]string{h3c.CommandClients: body.String()}}
	req := workflow.CollectRequest{
		Targets: targets, Dimensions: []evidence.Dimension{wireless.DimensionClients},
		Vendor: h3c.New(h3c.Options{}), Store: store, Now: func() time.Time { return t0 },
		Dialer: &dialer{acs: map[netip.Addr]*controller{d.Mgmt: ac}},
		Export: func(context.Context, capture.Capture, cache.Receipt) error { return nil },
	}
	b.ReportAllocs()
	for b.Loop() {
		res, err := workflow.Collect(b.Context(), req)
		ds := res.Dimensions[d.ID][wireless.DimensionClients]
		if err != nil || !ds.Status.Complete() || ds.Facts != 1000 {
			b.Fatalf("collection: %+v, %v", ds, err)
		}
	}
}
