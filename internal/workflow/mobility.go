package workflow

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

// Mobility prefers the same verified, batch-scoped client tables as Timeline.
// The boolean distinguishes a complete empty or failed sample from no history.
func Mobility(ctx context.Context, h History, v Vendor, start, end time.Time, p roam.Params, keep func(wireless.MAC) bool) ([]roam.Track, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if !start.Before(end) || p.Validate() != nil {
		return nil, false, errors.New("mobility: invalid window or roaming policy")
	}
	scan := mobilityScan{reader: newStationReader(v, true), start: start, end: end, keep: keep}
	tracks, err := p.AnalyzeBatches(ctx, func(yield func(roam.Batch) error) error {
		err := h.Walk(ctx, start, end, func(id string, at time.Time, d device.Device, c capture.Capture, r cache.Receipt) error {
			m, err := scan.reader.read(ctx, id, at, d, c, r)
			if err != nil {
				return err
			}
			if !m.clients {
				return nil
			}
			if id != scan.id {
				if err := scan.flush(yield); err != nil {
					return err
				}
				scan.id = id
				scan.batch = roam.Batch{Complete: map[string]bool{}}
			}
			return scan.add(ctx, m)
		})
		if err != nil {
			return err
		}
		return scan.flush(yield)
	})
	return tracks, scan.id != "", err
}

type mobilityScan struct {
	reader     stationReader
	start, end time.Time
	keep       func(wireless.MAC) bool
	id         string
	batch      roam.Batch
}

func (s *mobilityScan) flush(yield func(roam.Batch) error) error {
	if !s.batch.Gap && len(s.batch.Complete) == 0 {
		return nil
	}
	return yield(s.batch)
}

func (s *mobilityScan) add(ctx context.Context, m stationMember) error {
	if len(m.gaps) != 0 {
		s.batch.Gap = true
	}
	if m.snapshot == nil {
		return nil
	}
	clients := m.snapshot.Clients
	if !clients.Status.Complete() {
		s.batch.Gap = true
		return nil
	}
	if clients.ObservedAt.Before(s.start) || !clients.ObservedAt.Before(s.end) {
		return nil
	}
	key := m.base.DeviceKey
	s.batch.Complete[key] = true
	for _, o := range roam.Observe(m.snapshot) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.keep != nil && !s.keep(o.MAC) {
			continue
		}
		o.Collection, o.DeviceKey = s.id, key
		s.batch.Clients = append(s.batch.Clients, o)
	}
	return nil
}
