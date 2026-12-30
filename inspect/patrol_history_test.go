package inspect

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func patrolHistorySample(state string) stationSample {
	return stationSample{
		clients: stationTable(),
		aps:     "Total number of APs: 1\nAP name: floor\nAP ID: 1\nState: " + state + "\nSerial ID: LAB-01\n",
	}
}

func patrolHistoryItems(t *testing.T, p patrol.Report, want int) []patrol.History {
	t.Helper()
	var out []patrol.History
	for _, item := range p.Items {
		if item.Rule != string(health.RuleAPNotRunning) || item.Status != "fail" {
			if item.Assessment != nil {
				t.Fatalf("unrelated assessment: %+v", item)
			}
			continue
		}
		if item.Assessment == nil || item.Severity != "high" || item.Impact != 0 || item.Confirmation != ConfirmationNeedsVerification {
			t.Fatalf("history altered an unverified finding: %+v", item)
		}
		out = append(out, *item.Assessment)
	}
	if len(out) != want {
		t.Fatalf("got %d idle registrations, want %d: %+v", len(out), want, p)
	}
	return out
}

func patrolHistoryRead(t *testing.T, r *Reader, want int) []patrol.History {
	t.Helper()
	pinned := patrolStations(t, r, "")
	for _, h := range patrolHistoryItems(t, pinned, want) {
		if h.Kind != ConfirmationNeedsVerification || h.Samples != 0 {
			t.Fatalf("manual replay discovered history: %+v", h)
		}
	}
	p, err := r.Patrol(t.Context(), patrol.Query{Now: stationTime().Add(time.Minute), Assistant: true})
	if err != nil || p.After != "stations" || p.Comparable || p.Before != "" || p.Checked != pinned.Checked {
		t.Fatalf("history changed the evaluation: %+v %v", p, err)
	}
	return patrolHistoryItems(t, p, want)
}

func TestPatrolAPHistory(t *testing.T) {
	t.Parallel()
	const unresolved = ConfirmationNeedsVerification
	run, idle := patrolHistorySample("Run"), patrolHistorySample("Idle")
	run.aps += "MAC address: 0200-5e20-0010\n"
	for _, tc := range []struct {
		name             string
		second, third    stationSample
		age              time.Duration
		kind             string
		samples, changes int
	}{
		{"run to idle", run, stationSample{}, 0, "suspected_offline", 2, 1},
		{"two changes", run, idle, 24 * time.Hour, "flapping", 3, 2},
		{"outside day", run, idle, 24*time.Hour + time.Second, "suspected_offline", 2, 1},
		{"short idle", idle, idle, 7*24*time.Hour - time.Second, unresolved, 3, 0},
		{"week", idle, idle, 7 * 24 * time.Hour, "long_idle", 3, 0},
		{"week boundary", idle, idle, 7*24*time.Hour + time.Second, "long_idle", 3, 0},
		{"old running", idle, run, 7*24*time.Hour + time.Second, unresolved, 2, 0},
		{"two idle", idle, stationSample{}, 0, unresolved, 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root, now := t.TempDir(), stationTime()
			if tc.age != 0 {
				publishStations(t, root, "first", now.Add(-tc.age), 0, tc.third)
			}
			publishStations(t, root, "second", now.Add(-time.Hour), 0, tc.second)
			r := publishStations(t, root, "stations", now, 0, idle)
			h := patrolHistoryRead(t, r, 1)[0]
			if h.Kind != tc.kind || h.Samples != tc.samples || h.Changes != tc.changes || !h.Last.Equal(now) {
				t.Fatalf("history: %+v", h)
			}
			first := now.Add(-time.Hour)
			if tc.samples == 3 {
				first = now.Add(-tc.age)
			}
			if !h.First.Equal(first) {
				t.Fatalf("earliest observation %s, want %s", h.First, first)
			}
		})
	}
}

func TestPatrolAPHistoryGap(t *testing.T) {
	t.Parallel()
	run, idle := patrolHistorySample("Run"), patrolHistorySample("Idle")
	duplicate := strings.ReplaceAll(run.aps, "APs: 1", "APs: 2") + "AP name: other\nAP ID: 2\nState: Idle\nSerial ID: LAB-01\n"
	for _, tc := range []struct {
		name string
		gap  stationSample
	}{
		{"missing inventory", stationSample{clients: stationTable()}},
		{"reuse", stationSample{clients: stationTable(), aps: run.aps, reused: true}},
		{"same clock", stationSample{clients: stationTable(), aps: run.aps, apDelay: time.Hour}},
		{"replaced", stationSample{clients: stationTable(), aps: strings.ReplaceAll(run.aps, "LAB-01", "LAB-02")}},
		{"placeholder", stationSample{clients: stationTable(), aps: strings.ReplaceAll(run.aps, "LAB-01", "unknown")}},
		{"duplicate", stationSample{clients: stationTable(), aps: duplicate}},
		{"other AP", stationSample{clients: stationTable(), aps: strings.ReplaceAll(run.aps, "floor", "other")}},
		{"partial inventory", stationSample{clients: stationTable(), aps: strings.ReplaceAll(run.aps, "APs: 1", "APs: 2")}},
		{"unknown state", patrolHistorySample("Unknown")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root, now := t.TempDir(), stationTime()
			publishStations(t, root, "before", now.Add(-2*time.Hour), 0, run)
			publishStations(t, root, "gap", now.Add(-time.Hour), 0, tc.gap)
			r := publishStations(t, root, "stations", now, 0, idle)
			h := patrolHistoryRead(t, r, 1)[0]
			if h.Kind != ConfirmationNeedsVerification || h.Samples != 1 || h.Changes != 0 || !h.First.Equal(now) {
				t.Fatalf("bridged gap: %+v", h)
			}
		})
	}
}

func TestPatrolAPHistoryBound(t *testing.T) {
	t.Parallel()
	root, now := t.TempDir(), stationTime()
	idle := patrolHistorySample("Idle")
	// The only evidence of a full week is just outside the 32-batch cap.
	publishStations(t, root, "older", now.Add(-7*24*time.Hour), 0, idle)
	for i := 31; i > 0; i-- {
		publishStations(t, root, fmt.Sprintf("batch-%d", i), now.Add(-time.Duration(i)*time.Hour), 0, idle)
	}
	r := publishStations(t, root, "stations", now, 0, idle)
	h := patrolHistoryRead(t, r, 1)[0]
	if h.Kind != ConfirmationNeedsVerification || h.Samples != 32 || !h.First.Equal(now.Add(-31*time.Hour)) {
		t.Fatalf("unbounded replay: %+v", h)
	}
}

func TestPatrolAPHistoryCompetingClaim(t *testing.T) {
	t.Parallel()
	root, now := t.TempDir(), stationTime()
	idle := patrolHistorySample("Idle")
	oldest, middle := idle, idle
	const address = "MAC address: 0200-5e20-0010\n"
	oldest.aps += address
	middle.aps = strings.ReplaceAll(idle.aps, "APs: 1", "APs: 2") +
		"AP name: other\nAP ID: 2\nState: Run\nSerial ID: LAB-02\n" + address
	publishStations(t, root, "oldest", now.Add(-7*24*time.Hour), 0, oldest)
	publishStations(t, root, "earlier", now.Add(-2*time.Hour), 0, idle)
	publishStations(t, root, "competing", now.Add(-time.Hour), 0, middle)
	r := publishStations(t, root, "stations", now, 0, idle)
	h := patrolHistoryRead(t, r, 1)[0]
	if h.Kind != ConfirmationNeedsVerification || h.Samples != 3 {
		t.Fatalf("extended identity through a competing claim: %+v", h)
	}
}

func TestPatrolAPHistoryRegistrations(t *testing.T) {
	t.Parallel()
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	const idle = "State                         : Idle"
	for _, sample := range []*stationSample{&master, &backup} {
		sample.aps = strings.Replace(sample.aps, idle, idle+"\nBackup type: Idle", 1)
	}
	for _, tc := range []struct {
		name       string
		second     stationSample
		restricted bool
		want       string
		count      int
	}{
		{"verified", backup, false, "shared_registration", 2},
		{"conflict", master, false, ConfirmationNeedsVerification, 2},
		{"hidden peer", backup, true, ConfirmationNeedsVerification, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := stationSamples(t, 0, master, tc.second)
			if tc.restricted {
				r.Authorize = func(d device.Device) bool { return d.ID == "ac0" }
			}
			for _, h := range patrolHistoryRead(t, r, tc.count) {
				if h.Kind != tc.want {
					t.Fatalf("unverified peer claim: %+v", h)
				}
			}
		})
	}
}

func TestPatrolAPHistoryScopeAndAnchor(t *testing.T) {
	t.Parallel()
	root, now := t.TempDir(), stationTime()
	run, idle := patrolHistorySample("Run"), patrolHistorySample("Idle")
	other := stationSample{clients: stationTable(), aps: strings.ReplaceAll(run.aps, "LAB-01", "LAB-02")}
	publishStations(t, root, "before", now.Add(-2*time.Hour), 0, run, other)
	publishStations(t, root, "smaller", now.Add(-time.Hour), 0, run)
	r := publishStations(t, root, "stations", now, 0, idle, other)
	h := patrolHistoryRead(t, r, 1)[0]
	if h.Kind != ConfirmationNeedsVerification || h.Samples != 1 {
		t.Fatalf("bridged a changed scope: %+v", h)
	}
	publishStations(t, root, "newer", now.Add(time.Minute), 0, run, other)
	r.Authorize = func(d device.Device) bool { return d.ID == "ac0" }
	q := patrol.Query{Now: now.Add(2 * time.Minute), Scheduled: true, After: "stations"}
	p, err := r.Patrol(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	h = patrolHistoryItems(t, p, 1)[0]
	if h.Kind != "suspected_offline" || h.Samples != 3 || !h.Last.Equal(now) {
		t.Fatalf("wrong scheduled anchor or visible scope: %+v", h)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := r.classifyPatrolAPs(ctx, &p, nil, now); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestPatrolAPHistoryIdentity(t *testing.T) {
	t.Parallel()
	const serial = "LAB-01"
	for _, tc := range []struct {
		name string
		old  hardware
	}{
		{"ambiguous", hardware{serial: serial, ambiguous: true}},
		{"changed MAC", hardware{serial: serial, mac: wireless.MAC{2, 0, 0, 0, 0, 2}}},
		{"changed model", hardware{serial: serial, model: "other"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := &patrol.History{Kind: ConfirmationNeedsVerification}
			track := patrolAP{item: &patrol.Item{Assessment: h, Evidence: []string{"0"}}}
			current := hardware{serial: serial, mac: wireless.MAC{2, 0, 0, 0, 0, 1}, model: "model"}
			for i, id := range []hardware{current, {serial: serial}, tc.old} {
				ref := ObservationRef{ID: fmt.Sprint(i), ObservedAt: stationTime().Add(-time.Duration(i) * time.Hour)}
				track.observe(ref, id, wireless.APIdle)
			}
			if h.Samples != 2 || h.Kind != ConfirmationNeedsVerification {
				t.Fatalf("bridged missing identifiers: %+v", h)
			}
		})
	}
}

func TestPatrolAPHistoryClock(t *testing.T) {
	t.Parallel()
	h := &patrol.History{Kind: ConfirmationNeedsVerification}
	track := patrolAP{item: &patrol.Item{Assessment: h, Evidence: []string{"0"}}}
	id, at := hardware{serial: "LAB-01"}, stationTime()
	if track.observe(ObservationRef{ID: "wrong", ObservedAt: at}, id, wireless.APIdle) || h.Samples != 0 {
		t.Fatalf("accepted an unrelated observation: %+v", h)
	}
	for i, state := range []wireless.APState{wireless.APIdle, wireless.APRun, wireless.APIdle, wireless.APRun} {
		track.observe(ObservationRef{ID: fmt.Sprint(i), ObservedAt: at.Add(-time.Duration(i) * time.Hour)}, id, state)
	}
	if track.observe(ObservationRef{ID: "4", ObservedAt: at.Add(-time.Minute)}, id, wireless.APIdle) || h.Changes != 3 || h.Kind != "flapping" {
		t.Fatalf("regressed AP table clock: %+v", h)
	}
}
