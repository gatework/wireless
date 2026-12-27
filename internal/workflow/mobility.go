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
				if scan.batch.Complete == nil {
					scan.batch.Complete = make(map[string]bool)
				}
			}
			return scan.add(ctx, m)
		})
		if err != nil {
			return err
		}
		return scan.flush(yield)
	})
	return tracks, scan.found, err
}

type mobilityScan struct {
	reader     stationReader
	start, end time.Time
	keep       func(wireless.MAC) bool
	id         string
	batch      roam.Batch
	found      bool
}

func (s *mobilityScan) flush(yield func(roam.Batch) error) error {
	if !s.batch.Gap && len(s.batch.Complete) == 0 {
		return nil
	}
	s.found = true
	err := yield(s.batch)
	// AnalyzeBatches consumes each batch synchronously. Reuse the slice
	// while releasing all previous controller replies before the next poll.
	clear(s.batch.Complete)
	clear(s.batch.Clients)
	s.batch.Clients = s.batch.Clients[:0]
	s.batch.Gap = false
	return err
}

func (s *mobilityScan) add(ctx context.Context, m stationMember) error {
	for _, gap := range m.gaps {
		if !gap.ObservedAt.Before(s.start) && gap.ObservedAt.Before(s.end) {
			s.batch.Gap = true
		}
	}
	if m.snapshot == nil {
		return nil
	}
	clients := m.snapshot.Clients
	at := clients.ObservedAt
	if at.IsZero() {
		at = m.base.ObservedAt
	}
	if at.Before(s.start) || !at.Before(s.end) {
		return nil
	}
	if !clients.Status.Complete() || clients.ObservedAt.IsZero() {
		s.batch.Gap = true
		return nil
	}
	key := m.base.DeviceKey
	s.batch.Complete[key] = true
	for i := range clients.Facts {
		if err := ctx.Err(); err != nil {
			return err
		}
		client := &clients.Facts[i]
		if s.keep != nil && !s.keep(client.MAC) {
			continue
		}
		o := roam.ObserveClient(m.snapshot, client)
		o.Collection, o.DeviceKey = s.id, key
		s.batch.Clients = append(s.batch.Clients, o)
	}
	return nil
}
