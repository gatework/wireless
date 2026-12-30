package workflow

import (
	"sort"
	"time"
)

// Histories arrive by collection start, but overlapping collections can
// finish a command in the opposite order. Never move the latest time back.
type pollClock struct{ latest time.Time }

func (c *pollClock) advance(at time.Time) bool {
	if at.Before(c.latest) {
		return false
	}
	c.latest = at
	return true
}

type clientPeriod struct {
	key      string
	previous bool
}

type reversedSpan struct{ start, end time.Time }

type clientSequence struct {
	pollClock
	spans []reversedSpan
}

// Remember only the disjoint reversed spans, independently for each
// controller and comparison period. Every endpoint inside one of these
// spans may have an unobserved absence on the other side of a move.
type clientOrder struct {
	split     time.Time
	sequences map[clientPeriod]*clientSequence
	regressed bool
}

func (o *clientOrder) observe(key string, at time.Time) bool {
	if o.sequences == nil {
		o.sequences = make(map[clientPeriod]*clientSequence)
	}
	p := clientPeriod{key, at.Before(o.split)}
	s := o.sequences[p]
	if s == nil {
		s = new(clientSequence)
		o.sequences[p] = s
	}
	if s.advance(at) {
		return false
	}
	o.regressed = true
	// The right endpoints are nondecreasing. A further reversal can widen
	// the last span or join it to any number of earlier spans.
	for len(s.spans) > 0 {
		last := s.spans[len(s.spans)-1]
		if at.After(last.end) {
			break
		}
		if last.start.Before(at) {
			at = last.start
		}
		s.spans = s.spans[:len(s.spans)-1]
	}
	s.spans = append(s.spans, reversedSpan{at, s.latest})
	return true
}

func (o *clientOrder) affected(key string, at time.Time) bool {
	if !o.regressed {
		return false
	}
	s := o.sequences[clientPeriod{key, at.Before(o.split)}]
	if s == nil {
		return false
	}
	i := sort.Search(len(s.spans), func(i int) bool { return !s.spans[i].end.Before(at) })
	return i < len(s.spans) && !at.Before(s.spans[i].start)
}
