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

func (a *Analyzer) clients(ctx context.Context, p *period, s Sample, paired bool) (radioLoads, error) {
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
		key := servingRadio{c.APName, c.RadioID}
		v := wireless.ClientView{Controller: snap.Controller, Client: c}
		loads.Bind(&v, snap.Clients.Status == evidence.StatusComplete)
		if v.APConflict {
			p.note("ambiguous_ap")
			if a.opts.GroupBy == ByAP {
				continue
			}
		}
		group := ""
		if v.AP != nil {
			group = v.AP.Group
		}
		k := a.group(s, c.APName, group, c.SSID)
		total, grade := a.opts.Quality.Rating(quality.InputOf(&v))
		for _, count := range p.at(k, s.ClientsAt) {
			count.client(s.Collection, c.RSSI, total, grade)
		}
		if !v.APConflict {
			p.observe(s.Controller, s.ClientsAt, k, &v)
		}
		rk := sharedRadio{key, c.SSID}
		if a.opts.GroupBy == BySSID && v.Radio != nil && v.Radio.Measured() && !radios[rk] {
			radios[rk] = true
			for _, count := range p.at(k, s.APsAt) {
				count.radio(v.Radio.Usage, v.RadioLoad.Clients, a.opts.Quality.BusyClients, true)
			}
		}
	}
	return loads, nil
}

func (a *Analyzer) radios(ctx context.Context, p *period, s Sample, loads radioLoads) error {
	for i := range s.Snapshot.AccessPoints.Facts {
		if err := ctx.Err(); err != nil {
			return err
		}
		ap := &s.Snapshot.AccessPoints.Facts[i]
		k := a.group(s, ap.Name, ap.Group, "")
		if loads != nil && !loads.Conflicting(ap.Name) {
			for _, c := range p.at(k, s.ClientsAt) {
				c.sample(s.Collection)
			}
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
