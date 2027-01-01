package operator

import (
	"strings"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
)

// StationPresence describes the most recent consecutive rounds with no
// association across the complete controller set. Observations cannot
// establish a disconnection, a recovery or the duration of an interruption.
type StationPresence struct {
	State         string              `json:"state"`
	MissingRounds int                 `json:"missing_rounds"`
	Before        *StationWindowEvent `json:"before,omitempty"`
	Missing       *StationWindowEvent `json:"missing,omitempty"`
	After         *StationWindowEvent `json:"after,omitempty"`
}

// Only known supplementary tables can fail independently of the client
// trajectory. A gap with no dimension cannot be classified as optional.
func supplementalStationGap(e *workflow.StationEvent) bool {
	if e.Kind != "gap" {
		return false
	}
	switch e.Dimension {
	case wireless.DimensionDot1X, wireless.DimensionMAC, wireless.DimensionConflicts, wireless.DimensionConfiguration:
		return true
	}
	return false
}

// Replay provides every client table in command-clock order, including
// standby replicas and absences. The display projection drops both kinds
// of evidence under its budget and cannot be used to establish coverage.
func stationPresence(events []workflow.StationEvent, controllers, rounds int) *StationPresence {
	if rounds < 1 || rounds > StationWindowRunLimit || controllers < 1 || controllers > StationWindowMemberLimit/rounds {
		return nil
	}
	tables := presenceTables(events, controllers*rounds)
	if tables == nil {
		return nil
	}
	used := make(map[string]bool, rounds)
	keys := make(map[string]int, controllers)
	polls := make([]*workflow.StationEvent, 0, rounds)
	for n := range rounds {
		i := n * controllers
		first := tables[i]
		if first.Collection == "" || used[first.Collection] || i > 0 && !tables[i-1].ObservedAt.Before(first.ObservedAt) {
			return nil
		}
		used[first.Collection] = true
		poll := presenceRound(tables[i:i+controllers], keys, n)
		if poll == nil {
			return nil
		}
		polls = append(polls, poll)
	}
	return latestPresence(polls)
}

func presenceTables(events []workflow.StationEvent, want int) []*workflow.StationEvent {
	tables := make([]*workflow.StationEvent, 0, want)
	for i := range events {
		e := &events[i]
		if supplementalStationGap(e) {
			continue
		}
		if e.Kind == "gap" || e.Gap != "" || e.Ambiguous {
			return nil
		}
		if e.Kind == "association" || e.Kind == "absent" {
			if len(tables) == want || e.Dimension != "" && e.Dimension != wireless.DimensionClients {
				return nil
			}
			tables = append(tables, e)
		}
	}
	if len(tables) != want {
		return nil
	}
	return tables
}

// Each controller must appear exactly once in every round. Its stored
// counter is the next expected round, so a replacement key cannot fill a
// hole after round zero even if the controller count stays the same.
func presenceRound(tables []*workflow.StationEvent, keys map[string]int, n int) *workflow.StationEvent {
	first := tables[0]
	var primary *workflow.StationEvent
	var replica bool
	for i, e := range tables {
		if e.Collection != first.Collection || e.DeviceKey == "" || keys[e.DeviceKey] != n ||
			!wireless.SessionTimeVerified(first.ObservedAt, e.ObservedAt) || i > 0 && e.ObservedAt.Before(tables[i-1].ObservedAt) {
			return nil
		}
		keys[e.DeviceKey] = n + 1
		if e.Replica {
			if e.Kind != "association" {
				return nil
			}
			replica = true
		} else if e.Kind == "association" {
			if primary != nil {
				return nil
			}
			primary = e
		}
	}
	if primary != nil || replica {
		// A lone replica proves neither a unique position nor absence.
		return primary
	}
	return tables[len(tables)-1]
}

func latestPresence(polls []*workflow.StationEvent) *StationPresence {
	last := len(polls) - 1
	for last >= 0 && polls[last].Kind != "absent" {
		last--
	}
	if last < 0 {
		return &StationPresence{State: "consistent", After: presenceReference(polls[len(polls)-1])}
	}
	before := last - 1
	for before >= 0 && polls[before].Kind == "absent" {
		before--
	}
	out := &StationPresence{MissingRounds: last - before, Missing: presenceReference(polls[last])}
	if before >= 0 {
		out.Before = presenceReference(polls[before])
	}
	if last+1 < len(polls) {
		out.After = presenceReference(polls[last+1])
	}
	switch {
	case out.Before == nil && out.After == nil:
		out.State = "not_seen"
	case out.After == nil:
		out.State = "absent_after_seen"
	case out.Before == nil:
		out.State = "first_seen"
	case strings.TrimSpace(polls[before].SSID) == "" || strings.TrimSpace(polls[last+1].SSID) == "":
		out.State = "network_unverified"
	case polls[before].SSID != polls[last+1].SSID:
		out.State = "network_changed"
	default:
		out.State = "seen_again"
	}
	return out
}

func presenceReference(e *workflow.StationEvent) *StationWindowEvent {
	ref := &StationWindowEvent{CollectionID: e.Collection, Kind: e.Kind, ObservedAt: e.ObservedAt}
	if e.Kind == "association" {
		ref.DeviceKey = e.DeviceKey
	}
	return ref
}
