package health

import (
	"time"

	"github.com/gatework/wireless"
)

// APHistoryClass qualifies an observed state without changing a rule outcome.
type APHistoryClass string

// The zero value makes no claim about the AP's previous state.
const (
	APUnverified     APHistoryClass = ""
	APRecentlyIdle   APHistoryClass = "recently_idle"
	APPersistentIdle APHistoryClass = "persistent_idle"
	APFlapping       APHistoryClass = "flapping"
	APRecovered      APHistoryClass = "recovered"
	APObservedRun    APHistoryClass = "observed_run"
)

// APHistory keeps the contiguous end of a single controller's observations
// of one physical AP. Since is the first sample of its current state.
type APHistory struct {
	Class   APHistoryClass
	Since   time.Time
	LastRun time.Time
	Samples int

	at          time.Time
	state       wireless.APState
	transitions int
	consecutive int
}

const apHistoryDay = 24 * time.Hour

// Observe appends one independent sample. Unknown states and gaps in the
// evidence break the chain. Times describe observations, not event times.
func (h *APHistory) Observe(at time.Time, state wireless.APState) {
	if at.IsZero() || !state.Known() {
		*h = APHistory{}
		return
	}
	if h.at.IsZero() || !at.After(h.at) || at.Sub(h.at) > apHistoryDay {
		*h = APHistory{Since: at, state: state}
	}
	if h.state != state {
		h.transitions++
		h.consecutive = 0
		h.Since, h.state = at, state
	}
	h.Samples++
	h.consecutive++
	h.at = at
	if state == wireless.APRun {
		h.LastRun = at
	}
	h.Class = h.classify()
}

func (h *APHistory) classify() APHistoryClass {
	switch {
	case h.Samples < 2:
		return APUnverified
	case h.transitions >= 2:
		return APFlapping
	case h.state == wireless.APRun && h.transitions == 1:
		return APRecovered
	case h.state == wireless.APRun:
		return APObservedRun
	case h.consecutive >= 3 && h.at.Sub(h.Since) >= apHistoryDay:
		return APPersistentIdle
	case !h.LastRun.IsZero() && h.at.Sub(h.LastRun) <= apHistoryDay:
		return APRecentlyIdle
	default:
		return APUnverified
	}
}
