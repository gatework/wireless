package trend

import (
	"context"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
)

type servingRadio struct {
	ap string
	id int
}

// A history member describes exactly one AC. Aggregate the same radio load
// as Index without building reverse lookups for MACs, addresses or sessions.
type radioLoads = *wireless.ServingRadios

func (a *Analyzer) clients(ctx context.Context, p *period, s sampleView, paired bool) (radioLoads, error) {
	snap := s.Snapshot
	var aps []wireless.AccessPoint
	if paired {
		aps = snap.AccessPoints.Facts
	}
	loads := wireless.NewServingRadios(aps)
	for i := range snap.Clients.Facts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		loads.Add(&snap.Clients.Facts[i])
	}
	type sharedRadio struct {
		radio servingRadio
		ssid  string
	}
	radios := map[sharedRadio]bool{}
	for i := range snap.Clients.Facts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c := &snap.Clients.Facts[i]
		if paired && s.replica(p, c) {
			continue
		}
		key := servingRadio{c.APName, c.RadioID}
		v := wireless.ClientView{Controller: snap.Controller, Client: c}
		loads.Bind(&v, snap.Clients.Status == evidence.StatusComplete)
		group := ""
		if v.AP != nil {
			group = v.AP.Group
		}
		k := a.group(s.Sample, c.APName, group, c.SSID)
		// Even a rejected AP binding competes with a simultaneous claim
		// on another controller. Register it before filtering by group.
		p.observe(&s, k, &v)
		if v.APConflict {
			p.note("ambiguous_ap")
			if a.opts.GroupBy == ByAP {
				continue
			}
		}
		// A distinct association on a backup remains evidence of a client,
		// but its mirrored radio must not supply a second measurement.
		if s.tunnels != nil && s.tunnels.APReplica(v.AP) {
			v.Radio, v.RadioLoad = nil, wireless.RadioLoad{}
		}
		input := quality.InputOf(&v)
		total, grade := a.opts.Quality.Rating(input)
		for _, count := range p.at(k, s.ClientsAt) {
			count.client(s.Collection, c.RSSI, total, grade)
		}
		rk := sharedRadio{key, c.SSID}
		if a.opts.GroupBy == BySSID && input.UsageKnown && !radios[rk] {
			radios[rk] = true
			for _, count := range p.at(k, s.APsAt) {
				count.radio(input.Usage, input.Clients, a.opts.Quality.BusyClients, true)
			}
		}
	}
	return loads, nil
}

func (a *Analyzer) radios(ctx context.Context, p *period, s sampleView, loads radioLoads) error {
	inventory := loads
	if inventory == nil {
		inventory = wireless.NewServingRadios(s.Snapshot.AccessPoints.Facts)
	}
	for i := range s.Snapshot.AccessPoints.Facts {
		if err := ctx.Err(); err != nil {
			return err
		}
		ap := &s.Snapshot.AccessPoints.Facts[i]
		if s.tunnels != nil && s.tunnels.APReplica(ap) {
			continue
		}
		if !inventory.HasAP(ap.Name) {
			if ap.AmbiguousRadios() {
				p.note("ambiguous_radio")
			} else {
				p.note("ambiguous_ap")
			}
			continue
		}
		k := a.group(s.Sample, ap.Name, ap.Group, "")
		if loads != nil && !loads.Conflicting(ap.Name) {
			for _, c := range p.at(k, s.ClientsAt) {
				c.sample(s.Collection)
			}
		}
		if !ap.Running() {
			continue
		}
		for j := range ap.Radios {
			r := &ap.Radios[j]
			if !r.Measured() {
				continue
			}
			load, known := loads.Load(ap.Name, r.ID)
			for _, c := range p.at(k, s.APsAt) {
				c.radio(r.Usage, load.Clients, a.opts.Quality.BusyClients, known)
			}
		}
	}
	return ctx.Err()
}
