package trend

import (
	"context"
	"strings"
	"time"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

type sighting struct {
	obs        roam.Observation
	controller string
	group      key
	conflict   bool
}

type station struct {
	last  sighting
	moves []roam.Event
}

// Keep only verified moves. Shifting a full window overwrites the evicted
// event, releasing its names. Grow on demand, even for a large Burst.
func (s *station) addMove(params roam.Params, event roam.Event) bool {
	if len(s.moves) < params.Burst {
		s.moves = append(s.moves, event)
	} else {
		copy(s.moves, s.moves[1:])
		s.moves[len(s.moves)-1] = event
	}
	return params.ClosesPingPong(s.moves)
}

// A parsed field may share its backing storage with a multi-megabyte reply.
// Keep just the name and reuse the detached value while it is unchanged.
func retainName(previous, current string) string {
	if previous == current {
		return previous
	}
	return strings.Clone(current)
}

// A station observed on two controllers in the same batch cannot provide
// ordered transitions. Drop both locations from the mobility calculation.
func (p *period) observe(s *sampleView, k key, v *wireless.ClientView) {
	controller, at := s.Controller, s.ClientsAt
	c := v.Client
	if c.MAC.IsZero() {
		return
	}
	if i, duplicate := p.pending[c.MAC]; duplicate {
		p.arrivals[i].conflict = true
		return
	}
	p.pending[c.MAC] = len(p.arrivals)
	if v.APConflict {
		// Retain the claim but no usable location. A second claim for
		// this MAC will mark it as a conflict regardless of input order.
		p.arrivals = append(p.arrivals, sighting{obs: roam.Observation{MAC: c.MAC}})
		return
	}
	last := p.tracks[c.MAC].last
	k.name = retainName(last.group.name, k.name)
	o := roam.Observation{MAC: c.MAC, Host: v.Controller.Host, AP: retainName(last.obs.AP, c.APName), At: at,
		SSID: retainName(last.obs.SSID, c.SSID), DeviceKey: controller, APID: c.APID, BSSID: c.BSSID, Radio: c.RadioID, Channel: c.Channel, RSSI: c.RSSI, Online: c.Online, OnlineKnown: c.OnlineKnown}
	// Bind has verified the local AP name and any reported AP IDs.
	if v.AP != nil && v.AP.Running() && s.ClientsAt.Sub(s.APsAt).Abs() <= wireless.TunnelWindow {
		o.Tunnel.MAC = v.AP.MAC
		o.Tunnel.Serial = retainName(last.obs.Tunnel.Serial, v.AP.HardwareSerial())
		if s.tunnels != nil {
			o.Tunnel.PeerHost = s.tunnels.PeerHost(v.AP)
		}
	}
	p.arrivals = append(p.arrivals, sighting{obs: o, controller: controller, group: k})
}

func (p *period) begin(ctx context.Context, id string, params roam.Params) error {
	if p.batch == id {
		return nil
	}
	if err := p.flush(ctx, params); err != nil {
		return err
	}
	p.batch = id
	return nil
}

func (p *period) flush(ctx context.Context, params roam.Params) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(p.sampled) > 0 {
		for _, id := range p.expected {
			if !p.sampled[id] {
				p.note("incomplete_controller_sweep")
				p.gap = true
				break
			}
		}
	}
	// A failed client poll can hide a competing association anywhere in
	// this batch. Preserve measured values, but do not infer transitions
	// into or out of the incomplete batch.
	if p.gap {
		clear(p.tracks)
		p.gap = false
		p.releaseBatch()
		return nil
	}
	// A complete table that no longer contains the station ends its
	// observed association. An unrelated controller's poll cannot do so.
	for mac, prev := range p.tracks {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, present := p.pending[mac]
		if !present && p.sampled[prev.last.controller] {
			delete(p.tracks, mac)
		}
	}
	// Keep arrival order for reproducible sums. Reuse storage, but release
	// the previous batch's strings even when the next batch is smaller.
	for _, to := range p.arrivals {
		if err := ctx.Err(); err != nil {
			return err
		}
		mac := to.obs.MAC
		if to.conflict || to.obs.AP == "" {
			delete(p.tracks, mac)
			if to.conflict {
				p.note("ambiguous_station")
			}
			continue
		}
		prev := p.tracks[mac]
		gap := to.obs.At.Sub(prev.last.obs.At)
		if !params.Continuous(prev.last.obs, to.obs) {
			if !prev.last.obs.At.IsZero() && params.ContinuityGap(prev.last.obs, to.obs) == "ap_hardware_changed" {
				p.note("ap_hardware_changed")
			}
			prev = station{}
		} else {
			p.transition(&prev, to, params, gap)
		}
		prev.last = to
		p.tracks[mac] = prev
	}
	p.releaseBatch()
	return nil
}

func (p *period) releaseBatch() {
	clear(p.sampled)
	clear(p.pending)
	p.partial = nil
	clear(p.arrivals)
	p.arrivals = p.arrivals[:0]
}

// Attribute exposure and any observed transition to the destination sample.
// Keep only recent movements for the domain's bounce and burst rules.
func (p *period) transition(prev *station, to sighting, params roam.Params, gap time.Duration) {
	from := prev.last.obs
	buckets := p.at(to.group, to.obs.At)
	for _, c := range buckets {
		c.StationHours += gap.Hours()
	}
	if from.Host == to.obs.Host && from.AP == to.obs.AP && (!to.obs.OnlineKnown && to.obs.Online == 0 || to.obs.Online >= gap) {
		return
	}
	event, ok := params.Transition(from, to.obs)
	if !ok {
		return
	}
	bounce := event.Kind != roam.EventReassoc && prev.addMove(params, event)
	for _, c := range buckets {
		switch event.Kind {
		case roam.EventRoam:
			c.Roams++
		case roam.EventInterAC:
			c.InterAC++
		case roam.EventReassoc:
			c.Reassociations++
		}
		if bounce {
			c.PingPong++
		}
	}
}
