package workflow_test

import (
	"context"
	"errors"
	"net/netip"
	"strings"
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
		{"missing_controller", 3, true, ""},
		{"reassociation", 3, false, roam.EventReassoc}, {"missing_absent", 2, true, ""},
		{"missing_ambiguous", 4, true, ""},
		{"drifted", 3, true, ""},
		{"command_identity", 3, true, ""},
		{"sibling_failed", 3, false, roam.EventRoam},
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
					if i == 1 && strings.HasSuffix(tc.name, "absent") {
						station = "0200-5e10-0002"
					}
					o := capture.Output{Command: h3c.CommandClients, RecordedAt: at, Raw: "Total number of clients: 1\nMAC address: " + station + "\nSSID: " + ssid + "\nAP name: " + ap + "\nRadio ID: 1\n"}
					if tc.name == "reassociation" {
						o.Raw = "Total number of clients: 1\nMAC address: " + station + "\nSSID: staff\nAP name: ap-a\nRadio ID: 1\nOnline time: 0days 0hours 0minutes 3seconds\n"
					}
					c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{o}}
					r := ops.Receipt(d, v, []evidence.Dimension{wireless.DimensionClients}, c, cache.SourceCollected, nil)
					if i == 1 {
						switch tc.name {
						case "reused":
							r.Dimensions[0].Source = cache.SourceReused
						case "fallback":
							r.Dimensions[0].Commands[0].Source = cache.SourceFallback
						case "drifted":
							r.Failure = failure.CodeDrifted
						case "command_identity":
							r.Dimensions[0].Commands[0].Identity = cache.IdentityMismatch
						case "sibling_failed":
							r.Failure = failure.CodeTimeout
							r.Dimensions = append(r.Dimensions, cache.DimensionReceipt{Dimension: wireless.DimensionAccessPoints, Status: evidence.StatusFailed})
						case "ambiguous", "missing_ambiguous":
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
			expected := map[string]bool{"ac1": true}
			if strings.HasPrefix(tc.name, "missing_") {
				expected["ac3"] = true
			}
			r, err := workflow.Timeline(t.Context(), h, v, mac, t0.Add(-time.Hour), t0, roam.DefaultParams(), expected)
			if err != nil || r.Incomplete != tc.incomplete || len(r.Events) != tc.count || r.Events[tc.count-1].Transition != tc.move {
				t.Fatalf("timeline = %+v, err %v", r, err)
			}
			for _, e := range r.Events {
				if e.Kind == "absent" || e.Ambiguous != (strings.HasSuffix(tc.name, "ambiguous") && e.Collection == "ap-b") {
					t.Fatalf("invalid event %+v", e)
				}
				if e.Kind != "gap" && !e.SourceDigest.Valid() {
					t.Fatalf("missing command evidence %+v", e)
				}
			}
			// The same verified polls drive fleet and per-station reports.
			// The timeline additionally knows which controllers were expected.
			if tc.name == "missing_ambiguous" && (!r.Events[1].Ambiguous || !r.Events[2].Ambiguous) {
				t.Fatal("missing coverage suppressed a competing association")
			}
			if strings.HasPrefix(tc.name, "missing_") {
				return
			}
			tracks, found, err := workflow.Mobility(t.Context(), h, v, t0.Add(-time.Hour), t0, roam.DefaultParams(), func(m wireless.MAC) bool { return m == mac })
			if err != nil || !found || len(tracks) != 1 || tracks[0].MAC != mac {
				t.Fatalf("mobility = %+v found %v err %v", tracks, found, err)
			}
			tr := tracks[0]
			if tc.move == "" && len(tr.Events) != 0 || tc.move != "" && (len(tr.Events) == 0 || tr.Events[len(tr.Events)-1].Kind != tc.move) {
				t.Fatalf("different movement evidence %+v", tr)
			}
			for _, event := range tr.Events {
				if event.To.Collection == "" || event.To.DeviceKey != cache.DeviceKey(d, "") || event.To.SSID != "staff" {
					t.Fatalf("lost provenance %+v", event)
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := workflow.Timeline(ctx, nil, v, mac, t0.Add(-time.Hour), t0, roam.DefaultParams(), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
