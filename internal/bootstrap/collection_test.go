package bootstrap_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/wireless/internal/bootstrap"
)

func TestExportRequiresMatchingObservation(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.5"), Platform: "h3c_wireless", Labels: map[string]string{"view": "ac"}}
	for _, tc := range []string{"digest", "time", "identity", "future", "stale live", "fallback"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			batch, err := bootstrap.NewCollectionExport(t.TempDir(), func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			o := capture.Output{Command: "display selected table", Raw: "selected", RecordedAt: now}
			cr := cache.CommandReceipt{Command: o.Command, Digest: o.Digest(), ObservedAt: now, Source: cache.SourceCollected}
			key := cache.DeviceKey(d, "ac")
			switch tc {
			case "digest":
				cr.Digest = evidence.DigestString("superseded")
			case "time":
				cr.ObservedAt = now.Add(-time.Minute)
			case "identity":
				key = cache.DeviceKey(d, "different-view")
			case "future":
				o.RecordedAt = now.Add(time.Minute)
				cr.ObservedAt = o.RecordedAt
			case "stale live":
				o.RecordedAt = now.Add(-time.Minute)
				cr.ObservedAt = o.RecordedAt
			case "fallback":
				cr.Source = cache.SourceFallback
			}
			c := capture.Capture{DeviceKey: key, Host: d.Mgmt, Outputs: []capture.Output{o}}
			r := cache.Receipt{Device: d, Dimensions: []cache.DimensionReceipt{{Dimension: "table", Commands: []cache.CommandReceipt{cr}}}}
			if err := batch.Write(t.Context(), c, r); err == nil {
				t.Fatal("export accepted mismatched evidence")
			}
		})
	}
}
