package operator

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

func presenceSample(round int, key, ssid string) workflow.StationEvent {
	e := workflow.StationEvent{
		Collection: fmt.Sprintf("poll-%d", round), DeviceKey: key,
		ObservedAt: time.Date(2026, 12, 15, 10, round, 0, 0, time.UTC), Dimension: wireless.DimensionClients,
		Kind: "association", SSID: ssid, AP: "private-lobby",
	}
	if ssid == "" {
		e.Kind = "absent"
	}
	return e
}

func TestStationPresenceLatestAbsence(t *testing.T) {
	t.Parallel()
	const staff, guest = "private-staff", "private-guest"
	for _, tc := range []struct {
		name                          string
		networks                      []string
		state                         string
		count, before, missing, after int
	}{
		{"every round has a claim", []string{staff, staff, staff}, "consistent", 0, 0, 0, 3},
		{"never seen", []string{"", ""}, "not_seen", 2, 0, 2, 0},
		{"no previous observation", []string{"", "", staff, guest}, "first_seen", 2, 0, 2, 3},
		{"first sighting after latest absence", []string{staff, "", "", staff, guest}, "seen_again", 2, 1, 3, 4},
		{"second absence supersedes earlier return", []string{staff, "", staff, staff, ""}, "absent_after_seen", 1, 4, 5, 0},
		{"shift across networks", []string{staff, "", guest}, "network_changed", 1, 1, 2, 3},
		{"case sensitive", []string{staff, "", "Private-staff"}, "network_changed", 1, 1, 2, 3},
		{"newest episode only", []string{"", staff, "", guest, "", "", guest}, "seen_again", 2, 4, 6, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			events := make([]workflow.StationEvent, len(tc.networks))
			for i, ssid := range tc.networks {
				events[i] = presenceSample(i+1, "ac-key", ssid)
			}
			got := stationPresence(events, 1, len(events))
			if got == nil || got.State != tc.state || got.MissingRounds != tc.count {
				t.Fatalf("presence = %+v, want %s with %d missing rounds", got, tc.state, tc.count)
			}
			checkPresenceRef(t, got.Before, tc.before, "association", "ac-key")
			checkPresenceRef(t, got.Missing, tc.missing, "absent", "")
			checkPresenceRef(t, got.After, tc.after, "association", "ac-key")
			body, err := json.Marshal(got)
			if err != nil || strings.Contains(string(body), "private-") || !strings.Contains(string(body), `"missing_rounds"`) {
				t.Fatalf("unexpected presence payload: %s, %v", body, err)
			}
		})
	}
}

func checkPresenceRef(t *testing.T, ref *StationWindowEvent, round int, kind, key string) {
	t.Helper()
	if round == 0 {
		if ref != nil {
			t.Fatalf("unexpected reference %+v", ref)
		}
		return
	}
	source := presenceSample(round, key, "")
	if ref == nil || ref.Kind != kind || ref.DeviceKey != key || ref.CollectionID != source.Collection || !ref.ObservedAt.Equal(source.ObservedAt) {
		t.Fatalf("reference = %+v, want %s from %s with key %q", ref, kind, source.Collection, key)
	}
}

func TestStationPresenceIncompleteNetwork(t *testing.T) {
	t.Parallel()
	for _, idx := range []int{0, 2} {
		t.Run(fmt.Sprintf("unknown network in poll %d", idx+1), func(t *testing.T) {
			t.Parallel()
			events := []workflow.StationEvent{
				presenceSample(1, "ac", "private-staff"), presenceSample(2, "ac", ""), presenceSample(3, "ac", "private-staff"),
			}
			events[idx].SSID = ""
			got := stationPresence(events, 1, 3)
			if got == nil || got.State != "network_unverified" || got.Before == nil || got.After == nil || got.MissingRounds != 1 {
				t.Fatalf("unverified network = %+v", got)
			}
		})
	}
}

func TestStationPresenceCrossController(t *testing.T) {
	t.Parallel()
	backup := presenceSample(1, "b", "private-staff")
	backup.Replica = true
	events := []workflow.StationEvent{
		backup, presenceSample(1, "a", "private-staff"),
		presenceSample(2, "a", ""), presenceSample(2, "b", ""),
		presenceSample(3, "a", ""), presenceSample(3, "b", "private-staff"),
	}
	events[2].ObservedAt = events[2].ObservedAt.Add(-time.Second)
	got := stationPresence(events, 2, 3)
	if got == nil || got.State != "seen_again" || got.MissingRounds != 1 {
		t.Fatalf("cross-controller evidence = %+v", got)
	}
	checkPresenceRef(t, got.Before, 1, "association", "a")
	checkPresenceRef(t, got.Missing, 2, "absent", "")
	checkPresenceRef(t, got.After, 3, "association", "b")
	events = append(events[:2], events[4:]...)
	if got := stationPresence(events, 2, 2); got == nil || got.State != "consistent" || got.Missing != nil {
		t.Fatalf("other controller's absence = %+v", got)
	}
}

func TestStationPresenceRequiresComparableRounds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func([]workflow.StationEvent)
	}{
		{"duplicate controller", func(e []workflow.StationEvent) { e[1].DeviceKey = "a" }},
		{"duplicate in later poll", func(e []workflow.StationEvent) { e[3].DeviceKey = "a" }},
		{"substitution", func(e []workflow.StationEvent) { e[3].DeviceKey = "c" }},
		{"missing device key", func(e []workflow.StationEvent) { e[0].DeviceKey = "" }},
		{"missing collection", func(e []workflow.StationEvent) { e[0].Collection = "" }},
		{"duplicate collection", func(e []workflow.StationEvent) { e[2].Collection = e[0].Collection; e[3].Collection = e[0].Collection }},
		{"split collection", func(e []workflow.StationEvent) { e[2].Collection = e[0].Collection }},
		{"second claim", func(e []workflow.StationEvent) { e[1].Kind = "association" }},
		{"replica without primary", func(e []workflow.StationEvent) { e[0].Replica = true }},
		{"invalid replica", func(e []workflow.StationEvent) { e[1].Replica = true }},
		{"uncertain absence", func(e []workflow.StationEvent) { e[2].Ambiguous = true }},
		{"untrusted gap", func(e []workflow.StationEvent) { e[1].Gap = "incomplete_dimension" }},
		{"wrong dimension", func(e []workflow.StationEvent) { e[1].Dimension = wireless.DimensionDot1X }},
		{"no command clock", func(e []workflow.StationEvent) { e[0].ObservedAt = time.Time{} }},
		{"overlap", func(e []workflow.StationEvent) { e[1].ObservedAt = e[2].ObservedAt }},
		{"reversed clock", func(e []workflow.StationEvent) { e[3].ObservedAt = e[3].ObservedAt.Add(-time.Second) }},
		{"too far apart", func(e []workflow.StationEvent) {
			e[3].ObservedAt = e[3].ObservedAt.Add(30*time.Minute + time.Nanosecond)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			events := []workflow.StationEvent{
				presenceSample(1, "a", "staff"), presenceSample(1, "b", ""),
				presenceSample(2, "a", ""), presenceSample(2, "b", ""),
			}
			tc.change(events)
			if got := stationPresence(events, 2, 2); got != nil {
				t.Fatalf("unsupported inference = %+v", got)
			}
		})
	}
}

func TestStationPresenceUsesAllPolls(t *testing.T) {
	t.Parallel()
	events := []workflow.StationEvent{presenceSample(1, "a", "staff"), presenceSample(2, "a", "")}
	for i := range stationEventLimit + 1 {
		events = append(events, presenceSample(i+3, "a", "staff"))
	}
	n := len(events)
	if stationPresence(events, 1, n+1) != nil || stationPresence(events[1:], 1, n) != nil || stationPresence(events, 2, n) != nil || stationPresence(nil, 0, 0) != nil {
		t.Fatal("classified a partial history")
	}
	events = append(events, workflow.StationEvent{Kind: "ip_conflict"}, workflow.StationEvent{Kind: "authentication"})
	got := stationPresence(events, 1, n)
	if got == nil || got.State != "seen_again" || got.MissingRounds != 1 {
		t.Fatalf("all polls = %+v", got)
	}
	checkPresenceRef(t, got.After, 3, "association", "a")
	events = append(events, workflow.StationEvent{Kind: "gap"})
	if got := stationPresence(events, 1, n); got != nil {
		t.Fatalf("classified a gap as a complete interval: %+v", got)
	}
}

func TestStationPresenceClockBoundary(t *testing.T) {
	t.Parallel()
	events := []workflow.StationEvent{presenceSample(1, "a", ""), presenceSample(1, "b", "")}
	events[1].ObservedAt = events[0].ObservedAt.Add(30 * time.Minute)
	got := stationPresence(events, 2, 1)
	if got == nil || got.State != "not_seen" || got.Missing == nil || !got.Missing.ObservedAt.Equal(events[1].ObservedAt) {
		t.Fatalf("complete poll at comparison boundary = %+v", got)
	}
}

func TestReadStationWindowPresence(t *testing.T) {
	t.Parallel()
	q, root := windowRequest(t, 2)
	a, b := q.Targets[0], q.Targets[1]
	first, middle, last := q.Start, q.Start.Add(time.Minute), q.Start.Add(2*time.Minute)
	publishWindow(t, root, "pair", first,
		windowMember(a, first, "lobby", "Master"), windowMember(b, first.Add(time.Second), "lobby", "Backup"))
	publishWindow(t, root, "missing", middle,
		windowMember(a, middle, "", ""), windowMember(b, middle.Add(time.Second), "", ""))
	publishWindow(t, root, "next", last,
		windowMember(a, last, "", ""), windowMember(b, last.Add(time.Second), "hall", ""))
	got := readWindow(t, q)
	p := got.Presence
	if got.Incomplete || got.Roams != 0 || got.Replicas != 1 || got.Absences != 3 || p == nil || p.State != "seen_again" || p.MissingRounds != 1 {
		t.Fatalf("station presence = %+v, window = %+v", p, got)
	}
	if p.Before == nil || p.Before.CollectionID != "pair" || p.Before.DeviceKey != cache.DeviceKey(a, "") ||
		p.After == nil || p.After.CollectionID != "next" || p.After.DeviceKey != cache.DeviceKey(b, "") ||
		p.Missing == nil || p.Missing.DeviceKey != "" || p.Missing.CollectionID != "missing" || !p.Missing.ObservedAt.Equal(middle.Add(time.Second)) {
		t.Fatalf("wrong presence sources = %+v, %+v, %+v", p.Before, p.Missing, p.After)
	}
	incomplete := last.Add(time.Minute)
	publishWindow(t, root, "partial", incomplete, windowMember(a, incomplete, "", ""))
	if got := readWindow(t, q); !got.Incomplete || got.Presence != nil {
		t.Fatalf("kept a previous conclusion after losing a controller: %+v", got)
	}
}

func TestReadStationWindowPartialCommand(t *testing.T) {
	t.Parallel()
	for _, dim := range []evidence.Dimension{wireless.DimensionDot1X, wireless.DimensionMAC, wireless.DimensionConflicts, wireless.DimensionConfiguration} {
		t.Run(string(dim), func(t *testing.T) {
			t.Parallel()
			q, root := windowRequest(t, 1)
			d := q.Targets[0]
			first, next := q.Start, q.Start.Add(time.Minute)
			publishWindow(t, root, "before", first, windowMember(d, first, "lobby", ""))
			m := windowMember(d, next, "hall", "")
			m.Receipt = ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionClients, dim}, m.Capture, cache.SourceCollected, failure.New(failure.CodeTimeout, "collect"))
			publishWindow(t, root, "partial", next, m)
			got := readWindow(t, q)
			if got.Samples != 2 || got.Associations != 2 || got.MissingControllers != 0 || got.Absences != 0 || len(got.Events) != 2 {
				t.Fatalf("lost client evidence after %s timeout: %+v", dim, got)
			}
			if got.Incomplete || got.Presence == nil || got.Presence.State != "consistent" || got.Roams != 1 ||
				len(got.SupplementalGaps) != 1 || got.SupplementalGaps[0] != string(dim) {
				t.Fatalf("lost movement or supplemental gap after %s timeout: %+v", dim, got)
			}
		})
	}
}

func TestStationPresenceMixedGaps(t *testing.T) {
	t.Parallel()
	gap := workflow.StationEvent{Kind: "gap", Dimension: wireless.DimensionConflicts, Gap: "incomplete_dimension"}
	events := []workflow.StationEvent{presenceSample(1, "a", "staff"), gap, presenceSample(2, "a", ""), gap, presenceSample(3, "a", "staff")}
	timeline := workflow.StationTimeline{ClientSamples: 3, Incomplete: true, Events: events}
	got := stationSummary(timeline, 1, 3)
	if got.Incomplete || got.Presence == nil || got.Presence.State != "seen_again" || len(got.SupplementalGaps) != 1 || got.SupplementalGaps[0] != string(wireless.DimensionConflicts) {
		t.Fatalf("supplemental command failures = %+v", got)
	}
	timeline.Events = append(timeline.Events, gap)
	for _, dim := range []evidence.Dimension{wireless.DimensionClients, "", "unknown"} {
		timeline.Events[len(events)].Dimension = dim
		got = stationSummary(timeline, 1, 3)
		if !got.Incomplete || got.Presence != nil || got.Associations != 2 || got.Absences != 1 {
			t.Fatalf("supplemental gap concealed an unverified %q gap: %+v", dim, got)
		}
	}
}
