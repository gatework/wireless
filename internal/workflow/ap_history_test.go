package workflow_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestAPHistoryIndependentObservations(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		want health.APHistoryClass
	}{
		{"previous run", health.APRecentlyIdle},
		{"missing idle MAC", health.APRecentlyIdle},
		{"two prior idle", health.APPersistentIdle},
		{"intermittent", health.APFlapping},
		{"stale", health.APUnverified},
		{"different controller", health.APUnverified},
		{"different view", health.APUnverified},
		{"replaced serial", health.APUnverified},
		{"replaced MAC", health.APUnverified},
		{"unknown serial", health.APUnverified},
		{"matching timestamp", health.APUnverified},
		{"conflicting current", health.APUnverified},
		{"original current", health.APRecentlyIdle},
		{"malformed response", health.APUnverified},
		{"reused", health.APUnverified},
		{"partial", health.APUnverified},
		{"fallback", health.APUnverified},
		{"bad digest", health.APUnverified},
		{"failed poll between", health.APUnverified},
		{"failed before run", health.APUnverified},
		{"reused before run", health.APUnverified},
		{"stale current", health.APUnverified},
		{"missing AP between", health.APUnverified},
		{"count drift", health.APUnverified},
		{"duplicate receipt", health.APUnverified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			poll := tunnelPoll{"now", "1", "Idle", t0, t0}
			d, c := poll.sample()
			c.Outputs[1].Raw = strings.Replace(c.Outputs[1].Raw, "State: Run", "State: Idle", 1)
			v := h3c.New(h3c.Options{})
			s := v.Decode(c)
			ap := &s.AccessPoints.Facts[0]
			key := cache.DeviceKey(d, "")
			now := t0
			at := t0.Add(-12 * time.Hour)
			previous := tunnelPoll{"prior", "1", "Master", at, at}
			switch tc.name {
			case "different controller":
				previous.ac = "2"
			case "stale":
				previous.apsAt = t0.Add(-25 * time.Hour)
			case "stale current":
				now = t0.Add(25 * time.Hour)
			case "failed before run", "reused before run":
				ap.State = wireless.APRun
			case "different view":
				key = cache.DeviceKey(d, "other")
			case "matching timestamp":
				previous.apsAt = t0
			case "unknown serial":
				ap.Serial = "Unknown"
			case "missing idle MAC":
				ap.MAC = wireless.MAC{}
			}
			h := stationHistory{polls: []tunnelPoll{previous}}
			switch tc.name {
			case "conflicting current", "original current":
				h.polls = append(h.polls, tunnelPoll{"same-time", "1", "Idle", t0, t0})
			case "two prior idle", "intermittent", "failed poll between", "missing AP between", "failed before run", "reused before run":
				before := t0.Add(-24 * time.Hour)
				h.polls = append([]tunnelPoll{{"first", "1", "Idle", before, before}}, previous)
			}
			h.edit = func(p tunnelPoll, c *capture.Capture) {
				o := &c.Outputs[1]
				if p.batch == "first" || tc.name == "two prior idle" || p.batch == "same-time" && tc.name == "original current" {
					o.Raw = strings.Replace(o.Raw, "State: Run", "State: Idle", 1)
					return
				}
				switch tc.name {
				case "replaced serial":
					o.Raw = strings.Replace(o.Raw, "LAB-ONE", "LAB-TWO", 1)
				case "replaced MAC":
					o.Raw = strings.Replace(o.Raw, "5e10-0010", "5e10-0020", 1)
				case "malformed response":
					o.Raw = "-----"
				case "missing AP between":
					o.Raw = "Total number of APs: 0"
				case "count drift":
					o.Raw = strings.Replace(o.Raw, "APs: 1", "APs: 2", 1)
				}
			}
			h.editReceipt = func(p tunnelPoll, r *cache.Receipt) {
				if p.batch == "first" {
					return
				}
				dim := &r.Dimensions[1]
				switch tc.name {
				case "reused", "reused before run":
					dim.Source = cache.SourceReused
				case "partial":
					dim.Status = evidence.StatusPartial
				case "fallback":
					dim.Commands[0].Source = cache.SourceFallback
				case "bad digest":
					dim.Commands[0].Digest = evidence.DigestString("another AP")
				case "failed poll between", "failed before run":
					r.Failure, r.Dimensions = failure.CodeTimeout, nil
				case "duplicate receipt":
					r.Dimensions = append(r.Dimensions, *dim)
				}
			}
			out, err := workflow.APHistory(t.Context(), h.history(), v, wireless.NewIndex(s), map[string]string{s.Controller.Host: key}, now)
			if err != nil || out[ap].Class != tc.want {
				t.Fatalf("got %+v, %v; want %q", out[ap], err, tc.want)
			}
		})
	}
}

func TestAPHistoryDiscardsIncompleteWalk(t *testing.T) {
	t.Parallel()
	d, c := (tunnelPoll{"current", "1", "Master", t0, t0}).sample()
	v := h3c.New(h3c.Options{})
	s := v.Decode(c)
	before := t0.Add(-time.Hour)
	h := stationHistory{polls: []tunnelPoll{{"previous", "1", "Master", before, before}}}
	interrupted := historyFunc(func(ctx context.Context, start, end time.Time,
		visit func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error,
	) error {
		if err := h.history()(ctx, start, end, visit); err != nil {
			return err
		}
		return context.Canceled
	})
	keys := map[string]string{s.Controller.Host: cache.DeviceKey(d, "")}
	out, err := workflow.APHistory(t.Context(), interrupted, v, wireless.NewIndex(s), keys, t0)
	if !errors.Is(err, context.Canceled) || len(out) != 0 {
		t.Fatalf("partial walk visible: %+v, %v", out, err)
	}
}

func TestAPHistoryOverlappingPolls(t *testing.T) {
	t.Parallel()
	d, c := (tunnelPoll{"current", "1", "Master", t0, t0}).sample()
	v := h3c.New(h3c.Options{})
	s := v.Decode(c)
	keys := map[string]string{s.Controller.Host: cache.DeviceKey(d, "")}
	for _, tc := range []struct {
		name string
		want health.APHistoryClass
	}{
		{"out of order", health.APUnverified},
		{"AP missing", health.APUnverified},
		{"two older polls", health.APUnverified},
		{"client only", health.APRecovered},
		{"newer independent poll", health.APObservedRun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// The first acquisition starts earlier and observes the AP
			// later. A prior Run cannot erase the more recent Idle or gap.
			h := stationHistory{polls: []tunnelPoll{
				{"first", "1", "Idle", t0.Add(-4 * time.Minute), t0.Add(-time.Minute)},
				{"second", "1", "Master", t0.Add(-3 * time.Minute), t0.Add(-2 * time.Minute)},
			}}
			switch tc.name {
			case "two older polls":
				h.polls = append(h.polls, tunnelPoll{"third", "1", "Master", t0.Add(-120 * time.Second), t0.Add(-90 * time.Second)})
			case "newer independent poll":
				h.polls = append(h.polls, tunnelPoll{"third", "1", "Master", t0.Add(-40 * time.Second), t0.Add(-30 * time.Second)})
			}
			h.edit = func(p tunnelPoll, c *capture.Capture) {
				if p.batch == "first" {
					o := &c.Outputs[1]
					o.Raw = strings.Replace(o.Raw, "State: Run", "State: Idle", 1)
					if tc.name == "AP missing" {
						o.Raw = "Total number of APs: 0"
					}
				}
			}
			h.editReceipt = func(p tunnelPoll, r *cache.Receipt) {
				if p.batch == "second" && tc.name == "client only" {
					r.Dimensions = r.Dimensions[:1]
				}
			}
			got, err := workflow.APHistory(t.Context(), h.history(), v, wireless.NewIndex(s), keys, t0)
			if row := got[&s.AccessPoints.Facts[0]]; err != nil || row.Class != tc.want {
				t.Fatalf("got %+v, %v; want %q", row, err, tc.want)
			}
		})
	}
}
