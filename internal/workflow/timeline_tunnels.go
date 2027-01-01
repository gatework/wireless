package workflow

import (
	"context"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

// AP inventory is optional corroboration. A failed, reused or ambiguous
// receipt cannot disprove an independently verified client observation.
func (r stationReader) includeAPs(d device.Device, selected *capture.Capture, c capture.Capture, dims []cache.DimensionReceipt) {
	if aps, duplicate := historyDimension(dims, wireless.DimensionAccessPoints); aps != nil && !duplicate {
		r.selectObservation(d, selected, c, *aps)
	}
}

// History visits all authorized members of a collection together. Decide
// which observations are replicas only after the last member, then drop
// every reference to the decoded tables before reading the next collection.
func (r stationReader) walk(
	ctx context.Context,
	h History,
	start, end time.Time,
	visit func([]stationMember) error,
) error {
	var batch []stationMember
	flush := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		view := stationTunnels(batch, start, end)
		for i := range batch {
			batch[i].bindTunnels(view, start, end)
		}
		err := visit(batch)
		clear(batch)
		batch = batch[:0]
		return err
	}
	err := h.Walk(ctx, start, end, func(id string, at time.Time, d device.Device, c capture.Capture, receipt cache.Receipt) error {
		if len(batch) > 0 && batch[0].base.Collection != id {
			if err := flush(); err != nil {
				return err
			}
		}
		m, err := r.read(ctx, id, at, d, c, receipt)
		if err != nil {
			return err
		}
		batch = append(batch, m)
		return nil
	})
	if err != nil {
		return err
	}
	return flush()
}

func stationTunnels(batch []stationMember, start, end time.Time) wireless.TunnelView {
	// Client-only history needs no extra index. Count the usable tables
	// first, then include all competing in-window station claims.
	n := 0
	for i := range batch {
		s := batch[i].snapshot
		if s != nil && s.AccessPoints.Status.Complete() {
			n++
		}
	}
	if n < 2 {
		return wireless.TunnelView{}
	}
	snaps := make([]*wireless.Snapshot, 0, len(batch))
	for i := range batch {
		s := batch[i].snapshot
		if s == nil {
			continue
		}
		clients := !s.Clients.ObservedAt.Before(start) && s.Clients.ObservedAt.Before(end)
		aps := inventoryInScope(s, start, end)
		if !clients && !aps {
			continue
		}
		// AP-only evidence may establish a pair. Independently fence each
		// table by observation time, retaining the original row pointers.
		if clients != aps {
			scoped := *s
			if !aps {
				scoped.AccessPoints = evidence.NotRequested[wireless.AccessPoint](wireless.DimensionAccessPoints)
			} else {
				scoped.Clients = evidence.NotRequested[wireless.Client](wireless.DimensionClients)
			}
			s = &scoped
		}
		snaps = append(snaps, s)
	}
	return wireless.ReconcileTunnels(snaps)
}

func inventoryInScope(s *wireless.Snapshot, start, end time.Time) bool {
	at := s.AccessPoints.ObservedAt
	return s.Station == nil && !at.IsZero() && !at.Before(start) && at.Before(end)
}

type stationAP struct {
	row    *wireless.AccessPoint
	id     int
	tunnel roam.TunnelEvidence
}

func (m *stationMember) bindTunnels(view wireless.TunnelView, start, end time.Time) {
	m.tunnels = view
	s := m.snapshot
	if s == nil || len(s.Clients.Facts) == 0 || !s.AccessPoints.Status.Complete() || !inventoryInScope(s, start, end) {
		return
	}
	if s.Clients.ObservedAt.Sub(s.AccessPoints.ObservedAt).Abs() > wireless.TunnelWindow ||
		s.AmbiguousIdentity(wireless.DimensionAccessPoints) {
		return
	}
	// Even a sweep without a standby can disprove a takeover by showing
	// a different radio unit. Detach its serial once per AP, not per client.
	m.aps = make(map[string]stationAP, len(s.AccessPoints.Facts))
	for i := range s.AccessPoints.Facts {
		ap := &s.AccessPoints.Facts[i]
		if !ap.Running() {
			continue
		}
		m.aps[ap.Name] = stationAP{row: ap, id: ap.ID, tunnel: roam.TunnelEvidence{
			PeerHost: view.PeerHost(ap), MAC: ap.MAC, Serial: strings.Clone(ap.HardwareSerial()),
		}}
	}
}

func (m *stationMember) tunnelFor(c *wireless.Client) roam.TunnelEvidence {
	ap := m.aps[c.APName]
	if ap.id != 0 && c.APID != 0 && ap.id != c.APID {
		return roam.TunnelEvidence{}
	}
	return ap.tunnel
}
