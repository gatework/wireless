package workflow_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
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
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/trend"
	"github.com/gatework/wireless/vendors/h3c"
)

type historyFunc func(ctx context.Context, start, end time.Time, visit func(id string, at time.Time, d device.Device, c capture.Capture, r cache.Receipt) error) error

func (f historyFunc) Walk(ctx context.Context, start, end time.Time, visit func(id string, at time.Time, d device.Device, c capture.Capture, r cache.Receipt) error) error {
	return f(ctx, start, end, visit)
}

func TestTrendReplayContinuity(t *testing.T) {
	t.Parallel()
	vendor := h3c.New(h3c.Options{})
	d := device.Device{ID: "ac1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	opts := trend.Options{Window: 24 * time.Hour, End: t0, GroupBy: trend.BySite, Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()}
	for _, tc := range []struct {
		name string
		gap  bool
	}{
		{"reused", false}, {"other_table", false}, {"failed", true},
		{"partial", true}, {"wrong_time", true}, {"fallback_command", true},
		{"drifted", true}, {"mismatched", true}, {"other_run", true}, {"mismatched_dimension", true}, {"mismatched_probe", true}, {"other_command_batch", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := historyFunc(func(_ context.Context, _, _ time.Time, visit func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error) error {
				for i, ap := range []string{"one", "middle", "two"} {
					at := t0.Add(time.Duration(i-3) * time.Minute)
					o := capture.Output{Command: h3c.CommandClients, RecordedAt: at, Raw: "Total number of clients: 1\nMAC address: 0200-5e10-0001\nSSID: staff\nAP name: " + ap + "\nRadio ID: 1\n"}
					c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{o}}
					r := ops.Receipt(d, vendor, []evidence.Dimension{wireless.DimensionClients}, c, cache.SourceCollected, nil)
					if i == 1 {
						switch tc.name {
						case "reused":
							r.Dimensions[0].Source = cache.SourceReused
						case "other_table":
							r.Dimensions = []cache.DimensionReceipt{{Dimension: wireless.DimensionAccessPoints, Status: evidence.StatusFailed}}
						case "failed":
							r = cache.Receipt{Device: d, Failure: failure.Code("timeout")}
						case "drifted":
							r.Failure = failure.CodeDrifted
						case "mismatched":
							r.Identity = cache.IdentityMismatch
						case "other_run":
							c.Outputs[0].CollectionID = "different"
						case "partial":
							r.Dimensions[0].Status = evidence.StatusPartial
						case "wrong_time":
							r.Dimensions[0].ObservedAt = at.Add(-time.Hour)
						case "mismatched_dimension":
							r.Dimensions[0].Identity = cache.IdentityMismatch
						case "mismatched_probe":
							r.Dimensions[0].Commands[0].Identity = cache.IdentityMismatch
							c.Outputs[0].Identity = cache.IdentityMismatch
						case "other_command_batch":
							c.Outputs[0].CollectionID = "other"
						case "fallback_command":
							r.Dimensions[0].Commands[0].Source = cache.SourceFallback
						}
					}
					if err := visit(ap, at, d, c, r); err != nil {
						return err
					}
				}
				return nil
			})
			r, err := workflow.Trend(t.Context(), h, vendor, opts, nil)
			if tc.name == "mismatched" {
				// Reject an explicitly foreign member before considering any of its tables.
				if err == nil || len(r.Groups) != 0 {
					t.Fatalf("foreign controller supplied a trend: %+v, %v", r, err)
				}
				return
			}
			if err != nil || len(r.Groups) != 1 || !slices.Equal(r.Current.Collections, []string{"one", "two"}) {
				t.Fatalf("evidence = %+v, err = %v", r.Current, err)
			}
			m := r.Groups[0].Current
			if tc.gap && (m.StationHours != 0 || m.Roams != 0 || r.Current.Skipped != 1) {
				t.Fatalf("gap became a transition: %+v", m)
			}
			if !tc.gap && (m.Roams != 1 || m.StationHours != (2*time.Minute).Hours()) {
				t.Fatalf("unrelated round broke continuity: %+v", m)
			}
		})
	}
}

func TestTrendRejectsInconsistentHistoryAndCancellation(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	opts := trend.Options{Window: time.Hour, End: t0, GroupBy: trend.ByAP, Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()}
	reads := 0
	h := historyFunc(func(_ context.Context, _, _ time.Time, visit func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error) error {
		reads++
		other := d
		other.Labels = map[string]string{"view": "other"}
		return visit("attempt", t0.Add(-time.Minute), d, capture.Capture{Host: d.Mgmt}, cache.Receipt{Device: other})
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := workflow.Trend(ctx, h, nil, opts, nil); !errors.Is(err, context.Canceled) || reads != 0 {
		t.Fatalf("canceled before replay: %d reads, err %v", reads, err)
	}
	if _, err := workflow.Trend(t.Context(), h, nil, opts, nil); err == nil || reads != 1 {
		t.Fatalf("mismatched member accepted: %d reads, err %v", reads, err)
	}
}

func TestTrendCountsOriginalObservationsOnly(t *testing.T) {
	t.Parallel()
	vendor := h3c.New(h3c.Options{})
	d := device.Device{ID: "ac1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	at := t0.Add(-time.Minute)
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: h3c.CommandClients, RecordedAt: at, Raw: "Total number of clients: 1\nMAC address: 0200-5e10-0001\nAP name: lab-ap\nRadio ID: 1\n"}}}
	r := ops.Receipt(d, vendor, []evidence.Dimension{wireless.DimensionClients}, c, cache.SourceCollected, nil)
	h := historyFunc(func(_ context.Context, start, end time.Time, visit func(id string, at time.Time, d device.Device, c capture.Capture, r cache.Receipt) error) error {
		if !start.Equal(t0.Add(-48*time.Hour)) || !end.Equal(t0) {
			t.Fatalf("range %v %v", start, end)
		}
		for _, id := range []string{"original", "duplicate"} {
			if err := visit(id, at, d, c, r); err != nil {
				return err
			}
		}
		r.Dimensions[0].Source = cache.SourceReused
		r.Dimensions[0].ObservedAt = at.Add(time.Second)
		if err := visit("reused", at, d, c, r); err != nil {
			return err
		}
		r.Dimensions[0].Source = cache.SourceCollected
		r.Dimensions[0].Status = evidence.StatusPartial
		return visit("partial", at, d, c, r)
	})
	opts := trend.Options{Window: 24 * time.Hour, End: t0, GroupBy: trend.ByAP, Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()}
	r1, err := workflow.Trend(t.Context(), h, vendor, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r1.Current.Collections, []string{"original"}) || r1.Current.Skipped != 1 || r1.Current.ClientSamples != 1 || r1.Total != 1 || r1.Groups[0].Current.Stations != 1 {
		t.Fatalf("reused or incomplete evidence counted: %+v", r1)
	}
}
