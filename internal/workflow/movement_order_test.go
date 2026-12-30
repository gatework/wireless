package workflow_test

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/trend"
	"github.com/gatework/wireless/vendors/h3c"
)

type overlapPoll struct {
	started, recorded int
	ap                string // empty is a complete absence, "-" not requested, "?" malformed, "!" partial receipt
}

func overlappingHistory(polls []overlapPoll) historyFunc {
	v := h3c.New(h3c.Options{})
	d := device.Device{ID: "ac1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	start := t0.Add(-time.Hour)
	return func(_ context.Context, _, _ time.Time, visit func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error) error {
		for i, p := range polls {
			at := start.Add(time.Duration(p.recorded) * time.Minute)
			raw := "Total number of clients: 0\n"
			if p.ap != "" {
				raw = "Total number of clients: 1\nMAC address: 0200-5e10-0001\nSSID: staff\nAP name: " + p.ap + "\nRadio ID: 1\n"
			}
			if p.ap == "?" {
				raw = "-----"
			}
			c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: h3c.CommandClients, RecordedAt: at, Raw: raw}}}
			r := ops.Receipt(d, v, []evidence.Dimension{wireless.DimensionClients}, c, cache.SourceCollected, nil)
			if p.ap == "!" {
				r.Dimensions[0].Status = evidence.StatusPartial
			}
			if p.ap == "-" {
				r.Dimensions[0] = cache.DimensionReceipt{Dimension: wireless.DimensionClients, Status: evidence.StatusNotRequested}
				c.Outputs = nil
			}
			if err := visit(strconv.Itoa(i), start.Add(time.Duration(p.started)*time.Minute), d, c, r); err != nil {
				return err
			}
		}
		return nil
	}
}

func TestMovementOverlapPreservesSamples(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                      string
		polls                     []overlapPoll
		samples, sightings, moves int
		gap                       bool
	}{
		{"absence first", []overlapPoll{{0, 3, ""}, {1, 2, "lab"}, {4, 5, "hall"}}, 3, 2, 0, true},
		{"absence last", []overlapPoll{{0, 1, "lab"}, {1, 3, "hall"}, {2, 2, ""}}, 3, 2, 0, true},
		{"partial last", []overlapPoll{{0, 1, "lab"}, {1, 3, "hall"}, {2, 2, "?"}}, 2, 2, 0, true},
		{"partial receipt last", []overlapPoll{{0, 1, "lab"}, {1, 3, "hall"}, {2, 2, "!"}}, 2, 2, 0, true},
		{"start outside", []overlapPoll{{-3, 3, ""}, {-2, 2, "lab"}, {4, 5, "hall"}}, 3, 2, 0, true},
		{"two older then new interval", []overlapPoll{{0, 4, ""}, {1, 2, "lab"}, {2, 3, "hall"}, {4, 5, "west"}, {5, 6, "east"}}, 5, 4, 1, true},
		{"between disjoint gaps", []overlapPoll{
			{0, 1, "lab"}, {1, 3, "hall"}, {2, 2, ""}, {4, 4, "west"}, {5, 5, "east"}, {6, 7, "north"}, {6, 6, ""},
		}, 7, 5, 1, true},
		{"not requested", []overlapPoll{{0, 1, "lab"}, {1, 3, "-"}, {2, 2, "hall"}}, 2, 2, 1, false},
		{"different periods", []overlapPoll{{-4, 1, "lab"}, {-3, -1, "west"}, {2, 2, "hall"}}, 2, 2, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v := h3c.New(h3c.Options{})
			opts := trend.Options{Window: time.Hour, End: t0, GroupBy: trend.BySSID, Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()}
			reads := 0
			h := historyFunc(func(ctx context.Context, start, end time.Time, visit func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error) error {
				reads++
				return overlappingHistory(tc.polls)(ctx, start, end, visit)
			})
			tracks, found, err := workflow.Mobility(t.Context(), h, v, t0.Add(-time.Hour), t0, opts.Roaming, nil)
			if err != nil || !found || len(tracks) != 1 || reads != 1 {
				t.Fatalf("tracks=%d, found=%v, err=%v", len(tracks), found, err)
			}
			tr := tracks[0]
			if len(tr.Events) != tc.moves || tr.Sightings != tc.sightings || tr.HasGaps != tc.gap {
				t.Errorf("mobility moves=%d sightings=%d gap=%v", len(tr.Events), tr.Sightings, tr.HasGaps)
			}
			report, err := workflow.Trend(t.Context(), h, v, opts, nil)
			if err != nil || len(report.Groups) != 1 {
				t.Fatalf("groups=%d, err=%v", len(report.Groups), err)
			}
			if tc.gap && reads != 3 || !tc.gap && reads != 2 {
				t.Errorf("trend scans=%d, gap=%v", reads-1, tc.gap)
			}
			m := report.Groups[0].Current
			skipped := 0
			if tc.name == "partial last" || tc.name == "partial receipt last" {
				skipped = 1
			}
			if report.Current.Skipped != skipped {
				t.Errorf("measured tables counted as skipped: %d, want %d", report.Current.Skipped, skipped)
			}
			if report.Current.ClientSamples != tc.samples || m.Stations != tc.sightings || m.Roams != tc.moves || m.StationHours != (time.Duration(tc.moves)*time.Minute).Hours() ||
				slices.Contains(report.Current.Reasons, "client_time_regression") != tc.gap {
				t.Errorf("trend samples=%d stations=%d roams=%d hours=%g reasons=%v", report.Current.ClientSamples, m.Stations, m.Roams, m.StationHours, report.Current.Reasons)
			}
		})
	}
}

func TestTrendReorderedHistoryCannotChangeBetweenPasses(t *testing.T) {
	t.Parallel()
	v := h3c.New(h3c.Options{})
	opts := trend.Options{Window: time.Hour, End: t0, GroupBy: trend.BySSID, Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()}
	reads := 0
	h := historyFunc(func(ctx context.Context, start, end time.Time, visit func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error) error {
		reads++
		polls := []overlapPoll{{0, 1, "lab"}, {1, 3, "hall"}, {2, 2, ""}}
		if reads > 1 {
			polls[0].ap = "changed"
		}
		return overlappingHistory(polls)(ctx, start, end, visit)
	})
	r, err := workflow.Trend(t.Context(), h, v, opts, nil)
	if err == nil || len(r.Groups) != 0 || reads != 2 {
		t.Fatalf("inconsistent replay observed: reads=%d groups=%d err=%v", reads, len(r.Groups), err)
	}
}
