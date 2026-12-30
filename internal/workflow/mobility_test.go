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

func TestMobilityContradictoryPollOrder(t *testing.T) {
	t.Parallel()
	v := h3c.New(h3c.Options{})
	first := t0.Add(-10 * time.Minute)
	middle, last := first.Add(time.Minute), first.Add(2*time.Minute)
	mac := wireless.MAC{2, 0, 0x5e, 0x10, 0, 1}
	for _, order := range []string{"present first", "absent first", "sweep straddles start"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			h := stationHistory{polls: []tunnelPoll{
				{"first", "1", "", first, first}, {"present", "1", "", middle, middle},
				{"absent", "1", "", middle, middle}, {"last", "1", "", last, last},
			}}
			if order == "absent first" {
				h.polls[1], h.polls[2] = h.polls[2], h.polls[1]
			}
			if order == "sweep straddles start" {
				// The acquisition began before the request. All actual
				// command observations, including both claims, are in scope.
				for i := range 3 {
					h.polls[i].clientsAt = first.Add(time.Duration(i-3) * time.Second)
				}
			}
			h.edit = func(poll tunnelPoll, c *capture.Capture) {
				c.Outputs[0].RecordedAt = poll.apsAt
				switch poll.batch {
				case "present":
					for i := range c.Outputs {
						o := &c.Outputs[i]
						o.Raw = strings.NewReplacer("lobby", "hall", "AP ID: 11", "AP ID: 21").Replace(o.Raw)
					}
				case "absent":
					c.Outputs[0].Raw = "Total number of clients: 0"
				}
			}
			p := roam.DefaultParams()
			tl, err := workflow.Timeline(t.Context(), h.history(), v, mac, first, t0, p, nil)
			if err != nil || !tl.Incomplete || len(tl.Events) != 3 || !tl.Events[1].Ambiguous ||
				tl.Events[1].Transition != "" || tl.Events[2].Transition != "" {
				t.Fatalf("timeline accepted conflicting tables: %+v err=%v", tl, err)
			}
			tracks, found, err := workflow.Mobility(t.Context(), h.history(), v, first, t0, p, nil)
			if err != nil || !found || len(tracks) != 1 {
				t.Fatalf("unexpected history coverage found=%v tracks=%d err=%v", found, len(tracks), err)
			}
			tr := tracks[0]
			if !tr.HasGaps || !tr.Insufficient || tr.Sightings != 3 || len(tr.Events) != 0 || tr.PingPong != nil {
				t.Fatalf("inferred %d moves through contradiction, gaps=%v insufficient=%v", len(tr.Events), tr.HasGaps, tr.Insufficient)
			}
		})
	}
}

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
