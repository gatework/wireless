package workflow

import (
	"context"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/health"
)

type apWindow struct {
	current *wireless.Snapshot
	rows    map[string]*apTrack
	clock   pollClock
}

type apTrack struct {
	ap      *wireless.AccessPoint
	mac     wireless.MAC
	history health.APHistory
}

// APHistory replays independent AP polls for the exact selected controller
// identities. Retain one rolling state per current AP, never historical bodies.
func APHistory(ctx context.Context, h History, v Vendor, ix *wireless.Index, keys map[string]string, now time.Time) (map[*wireless.AccessPoint]health.APHistory, error) {
	start := now.Add(-7 * 24 * time.Hour)
	windows := currentAPWindows(ix, keys, now)
	if len(windows) == 0 {
		return nil, ctx.Err()
	}
	reader := newTrendReader(v, start, now)
	err := h.Walk(ctx, start, now, func(id string, at time.Time, d device.Device, c capture.Capture, r cache.Receipt) error {
		key, err := historyKey(id, d, c, r)
		if err != nil {
			return err
		}
		if w := windows[key]; w != nil && len(w.rows) != 0 && !at.After(w.current.AccessPoints.ObservedAt) {
			return w.add(ctx, reader, start, d, c, r)
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	out := make(map[*wireless.AccessPoint]health.APHistory)
	for _, w := range windows {
		for _, row := range w.rows {
			if row.history.Samples > 0 {
				row.history.Observe(w.current.AccessPoints.ObservedAt, row.ap.State)
				out[row.ap] = row.history
			}
		}
	}
	return out, ctx.Err()
}

func currentAPWindows(ix *wireless.Index, keys map[string]string, now time.Time) map[string]*apWindow {
	windows := make(map[string]*apWindow)
	for _, s := range ix.Snapshots() {
		key := keys[s.Controller.Host]
		at := s.AccessPoints.ObservedAt
		if _, ok := ix.Snapshot(s.Controller.Host); !ok || key == "" || at.After(now) || now.Sub(at) > 24*time.Hour || !usableInventory(s) {
			continue
		}
		w := &apWindow{current: s, rows: map[string]*apTrack{}}
		for i := range s.AccessPoints.Facts {
			ap := &s.AccessPoints.Facts[i]
			if ap.State.Known() && ap.HardwareSerial() != "" {
				w.rows[ap.Name] = &apTrack{ap: ap, mac: ap.MAC}
			}
		}
		if len(w.rows) > 0 {
			windows[key] = w
		}
	}
	return windows
}

// The AP name identifies a row on one controller. The serial proves it is
// the same unit even while Idle, when the controller may omit its MAC.
func usableInventory(s *wireless.Snapshot) bool {
	if !s.AccessPoints.Status.Complete() || len(s.AccessPoints.Issues) != 0 || s.AmbiguousIdentity(wireless.DimensionAccessPoints) {
		return false
	}
	serials := make(map[string]bool, len(s.AccessPoints.Facts))
	macs := make(map[wireless.MAC]bool, len(s.AccessPoints.Facts))
	for i := range s.AccessPoints.Facts {
		ap := &s.AccessPoints.Facts[i]
		if !ap.MAC.IsZero() {
			if !ap.MAC.Unicast() || macs[ap.MAC] {
				return false
			}
			macs[ap.MAC] = true
		}
		if serial := ap.HardwareSerial(); serial != "" {
			if serials[serial] {
				return false
			}
			serials[serial] = true
		}
	}
	return true
}

func (w *apWindow) add(ctx context.Context, reader observationReader, start time.Time, d device.Device, c capture.Capture, r cache.Receipt) error {
	dim, duplicate := historyDimension(r.Dimensions, wireless.DimensionAccessPoints)
	if duplicate || controller.ReceiptFailure(r) != "" {
		w.reset()
		return nil
	}
	if dim == nil || dim.Status == evidence.StatusNotRequested {
		return nil
	}
	if dim.Source != cache.SourceCollected || !c.Host.IsValid() {
		w.reset()
		return nil
	}
	until := w.current.AccessPoints.ObservedAt
	if !dim.ObservedAt.IsZero() && (dim.ObservedAt.Before(start) || dim.ObservedAt.After(until)) {
		return nil
	}
	// Collections arrive by start time. Overlapping requests can sample
	// APs in the opposite order. Keep the latest table time across gaps
	// so an older response cannot replace a more recent Idle or absence.
	if !w.clock.advance(dim.ObservedAt) {
		w.reset()
		return nil
	}
	selected := capture.Capture{Host: d.Mgmt, DeviceKey: r.DeviceKey()}
	if reader.selectObservation(d, &selected, c, *dim).reason != "" {
		w.reset()
		return nil
	}
	if selected.Empty() {
		return ctx.Err()
	}
	if dim.ObservedAt.Equal(until) {
		// The history normally contains the original current capture.
		// Never count it twice or pick one of two conflicting versions.
		if len(selected.Outputs) != 1 || selected.Outputs[0].Digest() != tableDigest(w.current.AccessPoints) {
			w.rows = nil
		}
		return ctx.Err()
	}
	s, err := reader.vendor.DecodeContext(ctx, selected)
	if err != nil {
		return err
	}
	if !usableInventory(s) || !s.AccessPoints.ObservedAt.Equal(dim.ObservedAt) {
		w.reset()
		return nil
	}
	seen := make(map[string]bool, len(w.rows))
	for i := range s.AccessPoints.Facts {
		ap := &s.AccessPoints.Facts[i]
		if row := w.rows[ap.Name]; row != nil && row.matches(ap) {
			seen[ap.Name] = true
			row.history.Observe(dim.ObservedAt, ap.State)
		}
	}
	for name, row := range w.rows {
		if !seen[name] {
			row.history = health.APHistory{}
		}
	}
	return ctx.Err()
}

func (w *apWindow) reset() {
	for _, row := range w.rows {
		row.history = health.APHistory{}
	}
}

func (r *apTrack) matches(ap *wireless.AccessPoint) bool {
	if ap.HardwareSerial() != r.ap.Serial || ap.Model != "" && r.ap.Model != "" && ap.Model != r.ap.Model {
		return false
	}
	if !ap.MAC.IsZero() {
		if !ap.MAC.Unicast() || !r.mac.IsZero() && r.mac != ap.MAC {
			return false
		}
		r.mac = ap.MAC
	}
	return true
}
