package operator

import "github.com/gatework/wireless/internal/workflow"

// StationEchoChange compares AP keepalive counters bracketing a missing
// station poll. The references use AP command times, not client table times.
type StationEchoChange struct {
	Before   StationWindowEvent `json:"before"`
	After    StationWindowEvent `json:"after"`
	Requests int                `json:"requests"`
	Lost     int                `json:"lost"`
}

func stationEcho(events []workflow.StationEvent, p *StationPresence) *StationEchoChange {
	if p == nil || p.State != "seen_again" {
		return nil
	}
	var before *workflow.StationEvent
	for i := range events {
		e := &events[i]
		if e.Kind != "association" || e.Replica {
			continue
		}
		switch e.Collection {
		case p.Before.CollectionID:
			before = e
		case p.After.CollectionID:
			diff, ok := e.EchoSince(before)
			if !ok || !diff.Start.Before(p.Missing.ObservedAt) || !diff.End.After(p.Missing.ObservedAt) {
				return nil
			}
			out := &StationEchoChange{Before: *p.Before, After: *p.After, Requests: diff.Requests, Lost: diff.Lost}
			out.Before.Kind, out.Before.ObservedAt = "ap_echo", diff.Start
			out.After.Kind, out.After.ObservedAt = "ap_echo", diff.End
			return out
		}
	}
	return nil
}
