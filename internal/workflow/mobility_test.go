package workflow_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestMobilityHistoryPrecedence(t *testing.T) {
	t.Parallel()
	vendor := h3c.New(h3c.Options{})
	d := device.Device{ID: "ac-1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	for _, tc := range []struct {
		name             string
		found, wantError bool
	}{
		{"empty", true, false}, {"reused", false, false}, {"before", false, false}, {"end", false, false}, {"failed", true, false}, {"unrelated", false, false}, {"missing", false, false}, {"wrong device", false, true}, {"wrong identity", false, true}, {"unavailable", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := historyFunc(func(_ context.Context, _, _ time.Time, visit func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error) error {
				at := t0.Add(-time.Minute)
				switch tc.name {
				case "before":
					at = t0.Add(-time.Hour - time.Nanosecond)
				case "end":
					at = t0
				}
				c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: h3c.CommandClients, Raw: "Total number of clients: 0\n", RecordedAt: at}}}
				r := ops.Receipt(d, vendor, []evidence.Dimension{wireless.DimensionClients}, c, cache.SourceCollected, nil)
				switch tc.name {
				case "reused":
					r.Dimensions[0].Source = cache.SourceReused
				case "unrelated":
					r.Dimensions = []cache.DimensionReceipt{{Dimension: wireless.DimensionAccessPoints}}
				case "failed":
					r = cache.Receipt{Device: d, Failure: failure.CodeTimeout}
				case "wrong identity":
					r.Identity = cache.IdentityMismatch
				case "wrong device":
					c.DeviceKey = "other"
				case "missing":
					return nil
				case "unavailable":
					return errors.New("unavailable")
				}
				return visit("batch", at, d, c, r)
			})
			got, found, err := workflow.Mobility(t.Context(), h, vendor, t0.Add(-time.Hour), t0, roam.DefaultParams(), nil)
			if (err != nil) != tc.wantError || found != tc.found || len(got) != 0 {
				t.Fatalf("tracks=%+v found=%v err=%v", got, found, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := workflow.Mobility(ctx, nil, vendor, t0.Add(-time.Hour), t0, roam.DefaultParams(), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
