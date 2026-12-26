package trend

import (
	"context"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
)

type servingRadio struct {
	ap string
	id int
}

// A history member describes exactly one AC. Aggregate the same radio load
// as Index without building reverse lookups for MACs, addresses or sessions.
type radioLoads map[servingRadio]wireless.RadioLoad

func (a *Analyzer) clients(ctx context.Context, p *period, s Sample, paired bool) (radioLoads, error) {
	snap := s.Snapshot
	aps := map[string]*wireless.AccessPoint{}
	if paired {
		for i := range snap.AccessPoints.Facts {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			ap := &snap.AccessPoints.Facts[i]
			aps[ap.Name] = ap
		}
	}
	loads := radioLoads{}
	for i := range snap.Clients.Facts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c := &snap.Clients.Facts[i]
		key := servingRadio{c.APName, c.RadioID}
		load := loads[key]
		load.Clients++
		load.RxKbps += c.RxKbps
		load.TxKbps += c.TxKbps
		loads[key] = load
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
		v := wireless.ClientView{Controller: snap.Controller, Client: c, AP: aps[c.APName]}
		group := ""
		if v.AP != nil {
			v.Radio, _ = v.AP.Radio(c.RadioID)
			group = v.AP.Group
		}
		if snap.Clients.Status == evidence.StatusComplete {
			v.RadioLoad = loads[key]
		}
		k := a.group(s, c.APName, group, c.SSID)
		total, grade := a.opts.Quality.Rating(quality.InputOf(&v))
		for _, count := range p.at(k, s.ClientsAt) {
			count.client(s.Collection, c.RSSI, total, grade)
		}
		p.observe(s.Controller, s.ClientsAt, k, &v)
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
		if loads != nil {
			for _, c := range p.at(k, s.ClientsAt) {
				c.sample(s.Collection)
			}
		}
		for j := range ap.Radios {
			r := &ap.Radios[j]
			if !r.Measured() {
				continue
			}
			load := loads[servingRadio{ap.Name, r.ID}]
			for _, c := range p.at(k, s.APsAt) {
				c.radio(r.Usage, load.Clients, a.opts.Quality.BusyClients, loads != nil)
			}
		}
	}
	return ctx.Err()
}
