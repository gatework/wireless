package workflow_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/ops"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestTimelineContinuity(t *testing.T) {
	t.Parallel()
	v := h3c.New(h3c.Options{})
	d := device.Device{ID: "ac1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	mac := wireless.MAC{2, 0, 0x5e, 0x10, 0, 1}
	for _, tc := range []struct {
		name       string
		count      int
		incomplete bool
		move       roam.EventKind
	}{
		{"unchanged_ssid", 3, false, roam.EventRoam},
		{"different_ssid", 3, false, ""},
		{"reused", 2, false, roam.EventRoam},
		{"absent", 2, false, ""},
		{"fallback", 3, true, ""},
		{"ambiguous", 4, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := historyFunc(func(_ context.Context, _, _ time.Time, visit func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error) error {
				for i, ap := range []string{"ap-a", "ap-b", "ap-c"} {
					at := t0.Add(time.Duration(i-3) * time.Minute)
					ssid, station := "staff", mac.H3C()
					if i == 1 && tc.name == "different_ssid" {
						ssid = "guest"
					}
					if i == 1 && tc.name == "absent" {
						station = "0200-5e10-0002"
					}
					o := capture.Output{Command: h3c.CommandClients, RecordedAt: at, Raw: "Total number of clients: 1\nMAC address: " + station + "\nSSID: " + ssid + "\nAP name: " + ap + "\nRadio ID: 1\n"}
					c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{o}}
					r := ops.Receipt(d, v, []evidence.Dimension{wireless.DimensionClients}, c, cache.SourceCollected, nil)
					if i == 1 {
						switch tc.name {
						case "reused":
							r.Dimensions[0].Source = cache.SourceReused
						case "fallback":
							r.Dimensions[0].Commands[0].Source = cache.SourceFallback
						case "ambiguous":
							other := d
							other.ID = "ac2"
							other.Mgmt = netip.MustParseAddr("192.0.2.2")
							c2 := c
							c2.Host = other.Mgmt
							r2 := r
							r2.Device = other
							if err := visit(ap, at, other, c2, r2); err != nil {
								return err
							}
						}
					}
					if err := visit(ap, at, d, c, r); err != nil {
						return err
					}
				}
				return nil
			})
			r, err := workflow.Timeline(t.Context(), h, v, mac, t0.Add(-time.Hour), t0, roam.DefaultParams())
			if err != nil || r.Incomplete != tc.incomplete || len(r.Events) != tc.count || r.Events[tc.count-1].Transition != tc.move {
				t.Fatalf("timeline = %+v, err %v", r, err)
			}
			for _, e := range r.Events {
				if e.Kind != "gap" && !e.SourceDigest.Valid() {
					t.Fatalf("missing command evidence %+v", e)
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := workflow.Timeline(ctx, nil, v, mac, t0.Add(-time.Hour), t0, roam.DefaultParams()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
