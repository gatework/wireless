package roam

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gatework/wireless"
)

// trackBuilder needs just one preceding observation. To test whether the
// upper median gap exceeds Window, count the gaps on each side of Window.
type trackBuilder struct {
	track      Track
	last       Observation
	start      time.Time
	startKnown bool
	ambiguous  bool
	gaps, long int
	segment    int
	broken     bool
	recovering bool
	samples    int
}

// A failed poll ends the sampled interval. Start a fresh cadence estimate
// after the gap, keeping the previously observed events for inspection.
func (b *trackBuilder) missingPoll() {
	b.track.HasGaps = true
	b.recovering, b.broken = true, true
	b.gaps, b.long = 0, 0
}

func (b *trackBuilder) add(p Params, o Observation) {
	b.samples++
	if o.Incomplete {
		// End only this segment. Later complete observations can establish
		// a new interval without bridging the gap.
		b.missingPoll()
	}
	if o.At.IsZero() || o.MAC.IsZero() {
		b.track.Insufficient = true
	}
	a := b.last
	if b.track.Sightings > 0 && a == o {
		return
	}
	b.last = o
	b.track.Sightings++
	if b.track.Sightings == 1 {
		b.track.MAC = o.MAC
		b.start, b.startKnown = o.At, o.Start
		return
	}
	if b.ambiguous {
		return
	}
	if a.MAC != o.MAC || a.At.Equal(o.At) && !sameSighting(a, o) {
		b.ambiguous = true
		return
	}
	if a.At.Equal(o.At) {
		return
	}
	if a.Host == "" || o.Host == "" || a.AP == "" || o.AP == "" {
		b.ambiguous = true
		return
	}
	if b.broken || a.Incomplete || o.Incomplete {
		b.endSegment(p)
		b.broken = false
		return
	}
	b.gaps++
	if o.At.Sub(a.At) > p.Window {
		b.long++
	}
	if !p.Continuous(a, o) {
		b.endSegment(p)
		return
	}
	b.recovering = false
	if e, ok := event(a, o); ok {
		b.track.Events = append(b.track.Events, e)
	}
}

// Simultaneous samples cannot be ordered. Reject incompatible claims
// even when they share an AP name, independently of arrival order.
func sameSighting(a, b Observation) bool {
	return a.position() == b.position() && a.SSID == b.SSID && a.Radio == b.Radio &&
		a.BSSID == b.BSSID && a.Incomplete == b.Incomplete && a.Start == b.Start
}

// Never form a bounce or burst out of moves on opposite sides of a gap.
func (b *trackBuilder) endSegment(p Params) {
	if len(b.track.Events)-b.segment < 2 {
		b.segment = len(b.track.Events)
		return
	}
	pp := p.pingPong(b.track.Events[b.segment:])
	b.segment = len(b.track.Events)
	if pp == nil {
		return
	}
	total := b.track.PingPong
	if total == nil {
		b.track.PingPong = pp
		return
	}
	total.Bounces += pp.Bounces
	if total.Fastest == 0 || pp.Fastest > 0 && pp.Fastest < total.Fastest {
		total.Fastest = pp.Fastest
	}
	total.SameChannel = total.SameChannel || pp.SameChannel
	total.Edge = total.Edge || pp.Edge
	for _, ap := range pp.APs {
		if !slices.Contains(total.APs, ap) {
			total.APs = append(total.APs, ap)
		}
	}
}

func (b *trackBuilder) finish(p Params) Track {
	b.endSegment(p)
	t := b.track
	t.Host, t.Span = b.last.Host, b.last.At.Sub(b.start)
	if b.ambiguous || t.Events == nil {
		t.Events = []Event{}
	}
	t.Insufficient = t.Insufficient || b.recovering || b.ambiguous || (!b.startKnown && b.gaps > 0 && b.long >= (b.gaps+1)/2)
	if t.Insufficient {
		t.PingPong = nil
	}
	return t
}

// AnalyzeStream reads a replayable series of sightings. For chronological
// samples, memory grows with distinct stations and transitions, not polls.
// Only stations seen out of order require a second pass and stable sorting.
// scan must visit the same observations on both passes and respect ctx.
func (p Params) AnalyzeStream(ctx context.Context, scan func(context.Context, func(Observation)) error) ([]Track, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	stations := map[wireless.MAC]*trackBuilder{}
	unordered := map[wireless.MAC][]Observation{}
	err := scan(ctx, func(o Observation) {
		b := stations[o.MAC]
		if b == nil {
			b = new(trackBuilder)
			stations[o.MAC] = b
		} else if o.At.Before(b.last.At) {
			unordered[o.MAC] = nil
		}
		if _, replay := unordered[o.MAC]; replay {
			b.samples++
			b.track.Events = nil
			return
		}
		b.add(p, o)
	})
	if err != nil {
		return nil, err
	}
	if len(unordered) > 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		err = scan(ctx, func(o Observation) {
			if list, ok := unordered[o.MAC]; ok {
				unordered[o.MAC] = append(list, o)
			}
		})
		if err != nil {
			return nil, err
		}
	}
	out := make([]Track, 0, len(stations))
	for mac, b := range stations {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if list, ok := unordered[mac]; ok {
			if len(list) != b.samples {
				return nil, errors.New("roam: observation count changed during replay")
			}
			out = append(out, p.Analyze(list))
		} else {
			out = append(out, b.finish(p))
		}
	}
	sortTracks(out)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return out, nil
}
