package roam

import (
	"context"
	"errors"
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
}

func (b *trackBuilder) add(p Params, o Observation) {
	a := b.last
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
	if a.MAC != o.MAC || a.At.Equal(o.At) && (a.Host != o.Host || a.AP != o.AP) {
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
	b.gaps++
	if o.At.Sub(a.At) > p.Window {
		b.long++
	}
	if e, ok := event(a, o); ok {
		b.track.Events = append(b.track.Events, e)
	}
}

func (b *trackBuilder) finish(p Params) Track {
	t := b.track
	t.Host, t.Span = b.last.Host, b.last.At.Sub(b.start)
	if b.ambiguous || t.Events == nil {
		t.Events = []Event{}
	}
	t.Insufficient = b.ambiguous || (!b.startKnown && b.gaps > 0 && b.long >= (b.gaps+1)/2)
	if !t.Insufficient {
		t.PingPong = p.pingPong(t.Events)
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
			b.track.Sightings++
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
			if len(list) != b.track.Sightings {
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
