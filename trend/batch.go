package trend

import (
	"context"
	"errors"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

type sampleView struct {
	Sample
	tunnels *wireless.TunnelView
	prior   int
}

// A client-only member may already have been folded by Add before the
// first AP table. Its competing claim prevents treating two more sightings
// as a unique pair. The pending index is stable until the batch is flushed.
func (s *sampleView) replica(p *period, c *wireless.Client) bool {
	if s.tunnels == nil || !s.tunnels.ClientReplica(c) || p.partial[c.MAC] {
		return false
	}
	i, seen := p.pending[c.MAC]
	return !seen || i >= s.prior
}

// A streamed, incomplete client table can disprove uniqueness even though
// it contributes no measurements or track entries. Keep just the MACs for
// this sweep. AddBatch already includes such claims in ReconcileTunnels.
func (a *Analyzer) rememberPartial(ctx context.Context, s Sample) error {
	clients := s.Snapshot.Clients
	p := a.period(clients.ObservedAt)
	if p == nil {
		return nil
	}
	if err := p.begin(ctx, s.Collection, a.opts.Roaming); err != nil {
		return err
	}
	if p.partial == nil {
		p.partial = make(map[wireless.MAC]bool, len(clients.Facts))
	}
	for i := range clients.Facts {
		if err := ctx.Err(); err != nil {
			return err
		}
		p.partial[clients.Facts[i].MAC] = true
	}
	return nil
}

// AddBatch consumes verified members of one collection, in acquisition order.
// Supply all AP tables together. Client-only members may precede them via Add.
// Both physical polls count toward coverage. Only confirmed replicas in the
// same comparison period are omitted from capacity and movement calculations.
// Samples and their snapshots are borrowed for the duration of the call.
func (a *Analyzer) AddBatch(ctx context.Context, samples []Sample) error {
	if len(samples) == 0 {
		return ctx.Err()
	}
	id := samples[0].Collection
	tables := make(map[*period][]*wireless.Snapshot, 2)
	for _, s := range samples {
		if err := ctx.Err(); err != nil {
			return err
		}
		if id == "" || s.Collection != id {
			return errors.New("trend: expected a single nonempty collection")
		}
		a.partition(tables, s)
	}
	views := make(map[*period]*wireless.TunnelView, 2)
	prior := make(map[*period]int, 2)
	for _, p := range []*period{a.previous, a.current} {
		if len(tables[p]) < 2 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		view := wireless.ReconcileTunnels(tables[p])
		if view.Totals().BackupReplicas > 0 {
			views[p] = &view
		}
		if p.batch == id {
			prior[p] = len(p.arrivals)
		}
	}
	for _, s := range samples {
		p := a.period(s.APsAt)
		member := sampleView{Sample: s, tunnels: views[p], prior: prior[p]}
		if err := a.add(ctx, member); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// A sweep can straddle either window boundary. Keep each table exclusively
// in its own period, preserving row addresses for replica lookups. Incomplete
// tables can still contain competing claims that rule out a unique pair.
func (a *Analyzer) partition(tables map[*period][]*wireless.Snapshot, s Sample) {
	snap := s.Snapshot
	if snap == nil {
		return
	}
	cp, rp := a.period(s.ClientsAt), a.period(s.APsAt)
	if !snap.HasFullClientTable() {
		cp = a.period(snap.Clients.ObservedAt)
	}
	if !snap.AccessPoints.Status.Complete() {
		rp = a.period(snap.AccessPoints.ObservedAt)
	}
	if cp == rp {
		if cp != nil {
			tables[cp] = append(tables[cp], snap)
		}
		return
	}
	if cp != nil {
		clients := *snap
		clients.AccessPoints = evidence.NotRequested[wireless.AccessPoint](wireless.DimensionAccessPoints)
		tables[cp] = append(tables[cp], &clients)
	}
	if rp != nil {
		aps := *snap
		aps.Clients = evidence.NotRequested[wireless.Client](wireless.DimensionClients)
		tables[rp] = append(tables[rp], &aps)
	}
}
