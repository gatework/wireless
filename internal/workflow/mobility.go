package workflow

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

// Mobility prefers the same verified, batch-scoped client tables as Timeline.
// The boolean distinguishes a complete empty or failed sample from no history.
func Mobility(ctx context.Context, h History, v Vendor, start, end time.Time, p roam.Params, keep func(wireless.MAC) bool) ([]roam.Track, bool, error) {
	return MobilityInScope(ctx, h, v, start, end, p, keep, nil)
}

// MobilityInScope requires a complete client poll from every selected
// device in each active sweep. Pass nil only when no scope was declared.
func MobilityInScope(ctx context.Context, h History, v Vendor, start, end time.Time, p roam.Params, keep func(wireless.MAC) bool, expected []string) ([]roam.Track, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if !start.Before(end) || p.Validate() != nil {
		return nil, false, errors.New("mobility: invalid window or roaming policy")
	}
	reader := newStationReader(v, true)
	scan := mobilityScan{start: start, end: end, keep: keep, batch: roam.Batch{Complete: make(map[string]bool)}}
	tracks, err := p.AnalyzeVerifiedBatches(ctx, func(yield func(roam.Batch) error) error {
		return reader.walk(ctx, h, start, end, func(batch []stationMember) error {
			for i := range batch {
				if err := scan.add(ctx, &batch[i]); err != nil {
					return err
				}
			}
			if len(scan.batch.Complete) > 0 {
				for _, key := range expected {
					if !scan.batch.Complete[key] {
						scan.batch.Gap = true
						break
					}
				}
			}
			return scan.flush(yield)
		})
	}, func(o roam.Observation) bool {
		return reader.polls[clientPoll{o.DeviceKey, o.At.UTC()}] == 1 && !scan.order.affected(o.DeviceKey, o.At)
	})
	return tracks, scan.found, err
}

type mobilityScan struct {
	start, end time.Time
	keep       func(wireless.MAC) bool
	batch      roam.Batch
	found      bool
	order      clientOrder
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

func (s *mobilityScan) add(ctx context.Context, m *stationMember) error {
	// An overlapping partial command can invalidate an earlier move even
	// though it cannot provide a station position.
	if at := m.clientGapAt; !at.IsZero() && !at.Before(s.start) && at.Before(s.end) {
		s.order.observe(m.base.DeviceKey, at)
	}
	for _, gap := range m.gaps {
		if !gap.ObservedAt.Before(s.start) && gap.ObservedAt.Before(s.end) {
			s.batch.Gap = true
		}
	}
	if m.snapshot == nil || m.snapshot.Clients.Status == evidence.StatusNotRequested {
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
	key := m.base.DeviceKey
	if s.order.observe(key, at) {
		// Keep the sightings, but prevent either side of a late poll
		// from connecting to the next interval.
		s.batch.Gap = true
	}
	if !clients.Status.Complete() || clients.ObservedAt.IsZero() {
		s.batch.Gap = true
		return nil
	}
	s.batch.Complete[key] = true
	for i := range clients.Facts {
		if err := ctx.Err(); err != nil {
			return err
		}
		client := &clients.Facts[i]
		if m.tunnels.ClientReplica(client) || s.keep != nil && !s.keep(client.MAC) {
			continue
		}
		o := roam.ObserveClient(m.snapshot, client)
		o.Tunnel = m.tunnelFor(client)
		o.Collection, o.DeviceKey = m.base.Collection, key
		s.batch.Clients = append(s.batch.Clients, o)
	}
	return nil
}
