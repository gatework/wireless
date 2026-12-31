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
	start, end time.Time
	startKnown bool
	ambiguous  bool
	gaps, long int
	breaks     []int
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
	simultaneous := b.track.Sightings > 0 && a.At.Equal(o.At)
	if simultaneous && sameSighting(a, o) {
		return
	}
	b.last = o
	b.track.Sightings++
	b.includeTime(o)
	if b.track.Sightings == 1 {
		b.track.MAC = o.MAC
		return
	}
	if b.ambiguous {
		return
	}
	if a.MAC != o.MAC || simultaneous {
		b.ambiguous = true
		return
	}
	if a.Host == "" || o.Host == "" || a.AP == "" || o.AP == "" {
		b.ambiguous = true
		return
	}
	if b.broken || a.Incomplete || o.Incomplete {
		b.endSegment()
		b.broken = false
		return
	}
	b.gaps++
	if o.At.Sub(a.At) > p.Window {
		b.long++
	}
	if hardwareChanged(a, o) {
		b.missingPoll()
		b.broken = false
		b.endSegment()
		return
	}
	if !p.Continuous(a, o) {
		b.endSegment()
		return
	}
	b.recovering = false
	if e, ok := event(a, o); ok {
		b.track.Events = append(b.track.Events, e)
	}
}

// The last callback follows acquisition order. Overlapping acquisitions
// can deliver the earliest sighting last, even when no move is provable.
func (b *trackBuilder) includeTime(o Observation) {
	if o.At.IsZero() {
		return
	}
	if b.start.IsZero() || o.At.Before(b.start) {
		b.start, b.startKnown = o.At, o.Start
	}
	if !o.At.Before(b.end) {
		b.end, b.track.Host = o.At, o.Host
	}
}

// The same evidence may reappear in another collection. Uptime affects
// reassociation and event time, channel and signal affect bounce diagnosis.
// Independent collection IDs and IP changes do not alter those inferences.
func sameSighting(a, b Observation) bool {
	sameAssociation := a.MAC == b.MAC && a.position() == b.position() && a.SSID == b.SSID &&
		a.Radio == b.Radio && a.BSSID == b.BSSID
	sameMeasurements := a.Online == b.Online && a.OnlineKnown == b.OnlineKnown &&
		a.Channel == b.Channel && a.RSSI == b.RSSI
	sameEvidence := a.Incomplete == b.Incomplete && a.Start == b.Start && a.Tunnel == b.Tunnel
	return sameAssociation && sameMeasurements && sameEvidence
}

// Store at most one boundary per event. Repeated gaps and unchanged polls
// never add state. Later evidence may still invalidate an earlier move.
func (b *trackBuilder) endSegment() {
	n := len(b.track.Events)
	if n > 0 && (len(b.breaks) == 0 || b.breaks[len(b.breaks)-1] < n) {
		b.breaks = append(b.breaks, n)
	}
}

// Append a run of verified, continuous moves. Never form a bounce or burst
// out of moves on opposite sides of a gap.
func (t *Track) appendSegment(p Params, segment []Event) {
	start := len(t.Events)
	t.Events = append(t.Events, segment...)
	if t.Insufficient || len(segment) < 2 {
		return
	}
	pp := p.pingPong(t.Events[start:])
	if pp == nil {
		return
	}
	total := t.PingPong
	if total == nil {
		t.PingPong = pp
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
	return b.finishVerified(p, nil)
}

func (b *trackBuilder) finishVerified(p Params, valid func(Observation) bool) Track {
	t := b.track
	t.Span = b.end.Sub(b.start)
	t.Insufficient = t.Insufficient || b.recovering || b.ambiguous || (!b.startKnown && b.gaps > 0 && b.long >= (b.gaps+1)/2)
	if b.ambiguous || t.Events == nil {
		t.Events = []Event{}
		return t
	}
	// Compact in place. Only events before the current read cursor can
	// be overwritten, and the cleared tail releases removed observations.
	events := t.Events
	t.Events = events[:0]
	start := 0
	for _, end := range b.breaks {
		t.retainSegment(p, events[start:end], valid)
		start = end
	}
	t.retainSegment(p, events[start:], valid)
	clear(events[len(t.Events):])
	return t
}

func (t *Track) retainSegment(p Params, events []Event, valid func(Observation) bool) {
	start := 0
	if valid != nil {
		for i := range events {
			if !valid(events[i].From) || !valid(events[i].To) {
				t.HasGaps = true
				t.appendSegment(p, events[start:i])
				start = i + 1
			}
		}
	}
	t.appendSegment(p, events[start:])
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
