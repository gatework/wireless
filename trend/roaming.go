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
	moves []roam.Observation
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
func (p *period) observe(controller string, at time.Time, k key, v *wireless.ClientView) {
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
	kind := event.Kind
	bounce := false
	if kind != roam.EventReassoc {
		prev.moves = append(prev.moves, from, to.obs)
		if limit := max(4, 2*params.Burst); len(prev.moves) > limit {
			prev.moves = prev.moves[len(prev.moves)-limit:]
		}
		// Only count a return when this move closes it. An earlier return
		// retained in the rolling burst window cannot be counted a second time.
		moves := prev.moves
		if len(moves) >= 4 {
			bounce = params.Analyze(moves[len(moves)-4:]).PingPong != nil
		}
		if !bounce && len(moves)/2 >= params.Burst {
			pp := params.Analyze(moves).PingPong
			bounce = pp != nil && pp.Bounces == 0
		}
	}
	for _, c := range buckets {
		switch kind {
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
