package workflow_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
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
		{"ambiguous", 4, true, ""}, {"contradictory", 3, true, ""},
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
						case "contradictory":
							unseen := mac
							unseen[5]++
							c2 := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{clientPoll(at, unseen)}}
							r2 := ops.Receipt(d, v, []evidence.Dimension{wireless.DimensionClients}, c2, cache.SourceCollected, nil)
							if err := visit("another-poll", at, d, c2, r2); err != nil {
								return err
							}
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
				if e.Kind == "absent" || e.Ambiguous != ((strings.HasSuffix(tc.name, "ambiguous") || tc.name == "contradictory") && e.Collection == "ap-b") {
					t.Fatalf("invalid event %+v", e)
				}
				if e.Kind != "gap" && !e.SourceDigest.Valid() {
					t.Fatalf("missing command evidence %+v", e)
				}
			}
			opts := workflow.TimelineOptions{IncludeAbsent: true}
			all, err := opts.Replay(t.Context(), h, v, mac, t0.Add(-time.Hour), t0, roam.DefaultParams(), expected)
			if tc.name == "contradictory" && (len(all.Events) != 4 || !all.Events[1].Ambiguous || !all.Events[2].Ambiguous) {
				t.Fatalf("positive and negative evidence must both be ambiguous: %+v", all.Events)
			}
			visible := slices.DeleteFunc(all.Events, func(e workflow.StationEvent) bool { return e.Kind == "absent" })
			if err != nil || all.Incomplete != r.Incomplete || all.ClientSamples != r.ClientSamples || !slices.Equal(visible, r.Events) {
				t.Fatalf("absence projection changed movement evidence: %+v, %v", all, err)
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

// A complete negative observation is local to one controller. It can coexist
// with a positive observation on another controller and never means "offline".
func TestTimelineAbsentEvidence(t *testing.T) {
	t.Parallel()
	v := h3c.New(h3c.Options{})
	mac := wireless.MAC{2, 0, 0x5e, 0x10, 0, 1}
	ac1 := device.Device{ID: "ac1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	ac2 := device.Device{ID: "ac2", Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: h3c.Platform}
	expected := map[string]bool{"ac1": true, "ac2": true}
	start := t0.Add(-5 * time.Minute)
	for _, tc := range []struct {
		name string
		want string
	}{
		{"complete", "absent"}, {"empty", "absent"}, {"count_drift", "absent"}, {"duplicate", "absent"},
		{"reused", ""}, {"end", ""}, {"before", ""},
		{"partial", "gap"}, {"decode_partial", "gap"}, {"fallback", "gap"}, {"drifted", "gap"},
		{"mismatched_digest", "gap"}, {"wrong_dimension", "gap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := historyFunc(func(_ context.Context, _, _ time.Time, visit func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error) error {
				for _, d := range []device.Device{ac1, ac2} {
					at, station := start, mac
					if d.ID == "ac1" {
						station[5]++
						switch tc.name {
						case "end":
							at = t0
						case "before":
							at = start.Add(-time.Nanosecond)
						}
					}
					o := clientPoll(at, station)
					if d.ID == "ac1" && tc.name == "empty" {
						o.Raw = "Total number of clients: 0\n"
					} else if d.ID == "ac1" && tc.name == "decode_partial" {
						o.Raw = strings.Replace(o.Raw, "clients: 1", "clients: 40", 1)
					} else if d.ID == "ac1" && tc.name == "count_drift" {
						// Small nonzero count drift remains a complete table under the vendor contract.
						o.Raw = strings.Replace(o.Raw, "clients: 1", "clients: 2", 1)
					}
					c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{o}}
					r := ops.Receipt(d, v, []evidence.Dimension{wireless.DimensionClients}, c, cache.SourceCollected, nil)
					if d.ID == "ac1" {
						dim := &r.Dimensions[0]
						switch tc.name {
						case "duplicate":
							if err := visit("poll", start, d, c, r); err != nil {
								return err
							}
						case "reused":
							dim.Source = cache.SourceReused
						case "partial":
							dim.Status = evidence.StatusPartial
						case "fallback":
							dim.Commands[0].Source = cache.SourceFallback
						case "drifted":
							r.Failure = failure.CodeDrifted
						case "mismatched_digest":
							dim.Commands[0].Digest = evidence.DigestString("other")
						case "wrong_dimension":
							dim.Dimension = wireless.DimensionMAC
						}
					}
					if err := visit("poll", start, d, c, r); err != nil {
						return err
					}
				}
				return nil
			})
			opts := workflow.TimelineOptions{IncludeAbsent: true}
			got, err := opts.Replay(t.Context(), h, v, mac, start, t0, roam.DefaultParams(), expected)
			if err != nil || got.Incomplete != (tc.want != "absent") {
				t.Fatalf("timeline = %+v err %v", got, err)
			}
			var first, second string
			for _, e := range got.Events {
				if e.Kind == "absent" && (!e.SourceDigest.Valid() || e.DeviceKey != cache.DeviceKey(ac1, "") || e.Dimension != wireless.DimensionClients || e.Collection != "poll" || !e.ObservedAt.Equal(start)) {
					t.Fatalf("unverifiable absence: %+v", e)
				}
				switch e.Controller {
				case ac1.ID:
					first += e.Kind
				case ac2.ID:
					second += e.Kind
				}
			}
			if first != tc.want || second != "association" {
				t.Fatalf("got events %+v, want ac1=%q ac2=association", got.Events, tc.want)
			}
		})
	}
}

func clientPoll(at time.Time, station wireless.MAC) capture.Output {
	return capture.Output{Command: h3c.CommandClients, RecordedAt: at,
		Raw: "Total number of clients: 1\nMAC address: " + station.H3C() + "\nSSID: staff\nAP name: ap-a\nRadio ID: 1\n"}
}

func BenchmarkTimelineAbsent(b *testing.B) {
	v := h3c.New(h3c.Options{})
	d := device.Device{ID: "ac1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	mac := wireless.MAC{2, 0, 0x5e, 0x10, 0, 1}
	expected := map[string]bool{"ac1": true}
	var captures [24]capture.Capture
	var receipts [24]cache.Receipt
	for i := range captures {
		at := t0.Add(-time.Duration(i+1) * 5 * time.Minute)
		station := mac
		station[5] += byte(i % 2)
		captures[i] = capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{clientPoll(at, station)}}
		receipts[i] = ops.Receipt(d, v, []evidence.Dimension{wireless.DimensionClients}, captures[i], cache.SourceCollected, nil)
	}
	h := historyFunc(func(_ context.Context, _, _ time.Time, visit func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error) error {
		for i, c := range captures {
			at := c.Outputs[0].RecordedAt
			if err := visit(at.Format("150405"), at, d, c, receipts[i]); err != nil {
				return err
			}
		}
		return nil
	})
	opts := workflow.TimelineOptions{IncludeAbsent: true}
	b.ReportAllocs()
	for b.Loop() {
		r, err := opts.Replay(b.Context(), h, v, mac, t0.Add(-2*time.Hour), t0, roam.DefaultParams(), expected)
		if err != nil || len(r.Events) != len(captures) || r.Incomplete {
			b.Fatalf("invalid replay: %+v err %v", r, err)
		}
	}
}

func TestTimelineRecoversAfterGap(t *testing.T) {
	t.Parallel()
	v := h3c.New(h3c.Options{})
	d := device.Device{ID: "ac1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	mac := wireless.MAC{2, 0, 0x5e, 0x10, 0, 1}
	h := historyFunc(func(_ context.Context, _, _ time.Time, visit func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error) error {
		for i, ap := range []string{"ap-a", "ap-b", "ap-c", "ap-d"} {
			at := t0.Add(time.Duration(i-4) * 5 * time.Minute)
			o := clientPoll(at, mac)
			o.Raw = strings.Replace(o.Raw, "ap-a", ap, 1)
			c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{o}}
			r := ops.Receipt(d, v, []evidence.Dimension{wireless.DimensionClients}, c, cache.SourceCollected, nil)
			if i == 1 {
				r.Dimensions[0].Status = evidence.StatusFailed
			}
			if err := visit(ap, at, d, c, r); err != nil {
				return err
			}
		}
		return nil
	})
	opts := workflow.TimelineOptions{IncludeAbsent: true}
	r, err := opts.Replay(t.Context(), h, v, mac, t0.Add(-time.Hour), t0, roam.DefaultParams(), map[string]bool{d.ID: true})
	if err != nil || !r.Incomplete || r.ClientSamples != 3 || len(r.Events) != 4 || r.Events[1].Kind != "gap" || r.Events[2].Transition != "" || r.Events[3].Transition != roam.EventRoam {
		t.Fatalf("only consecutive good samples after the gap may establish a move: %+v, %v", r, err)
	}
}
