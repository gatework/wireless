package operator

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

func windowRequest(t *testing.T, count int) (StationWindowRequest, string) {
	t.Helper()
	root := t.TempDir()
	path, err := environment.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	targets := []device.Device{
		{ID: "ac1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform, Site: "lab"},
		{ID: "ac2", Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: h3c.Platform, Site: "lab"},
	}
	at := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	return StationWindowRequest{
		DBPath: path, Targets: targets[:count], MAC: wireless.MAC{2, 0, 0x5e, 0x10, 0, 1},
		Start: at, End: at.Add(time.Hour),
	}, root
}

func windowMember(d device.Device, at time.Time, ap, role string) environment.Member {
	mac := "0200-5e10-0001"
	if ap == "" {
		mac, ap = "0200-5e10-0002", "lobby"
	}
	id := "1" + strings.TrimPrefix(d.ID, "ac")
	apID := ""
	if role != "" {
		apID = "AP ID: " + id + "\n"
	}
	raw := "Total number of clients: 1\nMAC address: " + mac + "\nSSID: private-staff\n" +
		apID + "AP name: " + ap + "\nRadio ID: 1\nBSSID: 0200-5e10-0011\nVLAN ID: 20\nIPv4 address: 192.0.2.50\nRSSI: 30\n"
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: h3c.CommandClients, RecordedAt: at, Raw: raw}}}
	dims := []evidence.Dimension{wireless.DimensionClients}
	if role != "" {
		aps := "Total number of APs: 1\nAP name: " + ap + "\n" + apID + "MAC address: 0200-5e10-0010\n" +
			"Serial ID: LAB-ONE\nState: Run\nBackup type: " + role + "\n"
		c.Outputs = append(c.Outputs, capture.Output{Command: h3c.CommandAccessPoints, RecordedAt: at, Raw: aps})
		dims = append(dims, wireless.DimensionAccessPoints)
	}
	return environment.Member{Device: d, Capture: c, Receipt: ops.Receipt(d, h3c.New(h3c.Options{}), dims, c, cache.SourceCollected, nil)}
}

func publishWindow(t *testing.T, root, id string, at time.Time, members ...environment.Member) {
	t.Helper()
	run := environment.Collection{ID: id, Module: "wireless", Started: at, Finished: at, Devices: members}
	if err := environment.Publish(t.Context(), root, "lab", run); err != nil {
		t.Fatal(err)
	}
}

func readWindow(t *testing.T, q StationWindowRequest) StationWindow {
	t.Helper()
	got, err := ReadStationWindow(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestReadStationWindowCommandClocks(t *testing.T) {
	t.Parallel()
	q, root := windowRequest(t, 1)
	d := q.Targets[0]
	next := q.Start.Add(time.Minute)
	publishWindow(t, root, "late", q.End.Add(time.Hour), windowMember(d, q.Start, "lobby", ""))
	publishWindow(t, root, "next", next, windowMember(d, next, "hall", ""))
	publishWindow(t, root, "end", next, windowMember(d, q.End, "excluded", ""))
	auto := readWindow(t, q)
	if auto.Incomplete || auto.Samples != 2 || auto.Associations != 2 || auto.Roams != 1 || len(auto.Events) != 2 ||
		auto.Events[0].CollectionID != "late" || auto.Events[1].Kind != "roam" || !auto.First.Equal(q.Start) || !auto.Last.Equal(next) {
		t.Fatalf("command clocks = %+v", auto)
	}
	q.Runs = []string{"late", "next"}
	if pinned := readWindow(t, q); !reflect.DeepEqual(pinned, auto) {
		t.Fatalf("pinned = %+v, auto = %+v", pinned, auto)
	}
	q.Runs = []string{"late", "end"}
	if got := readWindow(t, q); !got.Incomplete || got.Samples != 1 || got.Roams != 0 || len(got.Events) != 1 || got.Events[0].CollectionID != "late" {
		t.Fatalf("exclusive end = %+v", got)
	}
	q.Runs = []string{}
	if got := readWindow(t, q); !got.Incomplete || got.Samples != 0 || got.MissingControllers != 1 || len(got.Events) != 0 {
		t.Fatalf("empty pins = %+v", got)
	}
}

func TestReadStationWindowAbsentBreaksContinuity(t *testing.T) {
	t.Parallel()
	q, root := windowRequest(t, 1)
	for i, ap := range []string{"lobby", "", "hall"} {
		at := q.Start.Add(time.Duration(i) * time.Minute)
		publishWindow(t, root, []string{"first", "absent", "last"}[i], at, windowMember(q.Targets[0], at, ap, ""))
	}
	got := readWindow(t, q)
	if got.Incomplete || got.Samples != 3 || got.Associations != 2 || got.Absences != 1 || got.Roams != 0 || len(got.Events) != 3 || got.Events[1].Kind != "absent" {
		t.Fatalf("absence = %+v", got)
	}
}

func TestReadStationWindowStandbyAndAmbiguity(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"Backup", ""} {
		t.Run("role="+role, func(t *testing.T) {
			t.Parallel()
			q, root := windowRequest(t, 2)
			at := q.Start
			publishWindow(t, root, "pair", at,
				windowMember(q.Targets[0], at, "lobby", "Master"),
				windowMember(q.Targets[1], at.Add(time.Second), "lobby", role))
			got := readWindow(t, q)
			if got.Samples != 2 || got.MissingControllers != 0 || got.Roams != 0 {
				t.Fatalf("samples = %+v", got)
			}
			if role == "Backup" {
				if got.Incomplete || got.Associations != 1 || got.Replicas != 1 || len(got.Events) != 1 ||
					got.Events[0].DeviceKey != cache.DeviceKey(q.Targets[0], "") {
					t.Fatalf("standby = %+v", got)
				}
			} else if !got.Incomplete || got.Replicas != 0 {
				t.Fatalf("ambiguous = %+v", got)
			}
		})
	}
}

func TestReadStationWindowRoundCoverage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		missing, skew bool
	}{
		{name: "both"}, {name: "middle member missing", missing: true}, {name: "incomparable clocks", skew: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			q, root := windowRequest(t, 2)
			d, peer := q.Targets[0], q.Targets[1]
			first, middle, last := q.Start, q.Start.Add(time.Minute), q.Start.Add(2*time.Minute)
			publishWindow(t, root, "first", first, windowMember(d, first, "lobby", ""), windowMember(peer, first, "", ""))
			members := []environment.Member{windowMember(d, middle, "hall", "")}
			if !tc.missing {
				at := middle
				if tc.skew {
					at = middle.Add(31 * time.Minute)
				}
				members = append(members, windowMember(peer, at, "", ""))
			}
			publishWindow(t, root, "middle", middle, members...)
			publishWindow(t, root, "last", last, windowMember(d, last, "", ""), windowMember(peer, last, "other", ""))
			got := readWindow(t, q)
			if got.MissingControllers != 0 || got.Associations != 3 || got.Incomplete != (tc.missing || tc.skew) {
				t.Fatalf("round coverage = %+v", got)
			}
			if !got.Incomplete {
				if got.Roams != 2 || got.Events[len(got.Events)-1].Kind != "inter_ac_roam" {
					t.Fatalf("roams = %+v", got)
				}
			} else if got.Roams != 0 || got.Reassociations != 0 {
				t.Fatalf("incomplete evidence for movement = %+v", got)
			}
		})
	}
}

func TestReadStationWindowScopesAndPrivacy(t *testing.T) {
	t.Parallel()
	q, root := windowRequest(t, 2)
	d, peer := q.Targets[0], q.Targets[1]
	peer.Site = "other"
	m := windowMember(d, q.Start, "lobby", "")
	m.Capture.Outputs = append(m.Capture.Outputs, capture.Output{
		Command: h3c.CommandConflicts, RecordedAt: q.Start, Raw: "192.0.2.50 0200-5e10-0001/2 0200-5e10-0002/3 12-18 11:34:56\n",
	})
	m.Receipt = ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionClients, wireless.DimensionConflicts}, m.Capture, cache.SourceCollected, nil)
	publishWindow(t, root, "round", q.Start, m, windowMember(peer, q.Start, "other", ""))
	q.Selector = q.Selector.WithSites("lab")
	got := readWindow(t, q)
	if !got.Incomplete || got.Samples != 1 || got.Conflicts != 1 || got.MissingControllers != 1 || got.Associations != 1 || len(got.Events) != 2 {
		t.Fatalf("historical selector = %+v", got)
	}
	body, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"lobby", "private-staff", "192.0.2.", "0200-5e10", "Total number", "\"ac1\"", "\"ac2\""} {
		if strings.Contains(string(body), private) {
			t.Fatalf("disclosed %q in window", private)
		}
	}
	q.Targets = q.Targets[:1]
	q.Selector = device.Selector{}
	if got := readWindow(t, q); got.Incomplete || got.Associations != 1 || got.Samples != 1 {
		t.Fatalf("current keys = %+v", got)
	}
	q.Targets[0].Labels = map[string]string{"view": "new"}
	if got := readWindow(t, q); !got.Incomplete || got.Samples != 0 || got.MissingControllers != 1 {
		t.Fatalf("changed view = %+v", got)
	}
}

func TestReadStationWindowErrors(t *testing.T) {
	t.Parallel()
	q, _ := windowRequest(t, 1)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ReadStationWindow(ctx, q); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled = %v", err)
	}
	q.Runs = make([]string, StationWindowRunLimit+1)
	if _, err := ReadStationWindow(t.Context(), q); !errors.Is(err, ErrStationWindowLimit) {
		t.Fatalf("limit = %v", err)
	}
	q.Runs = nil
	for _, targets := range [][]device.Device{q.Targets, nil, {}} {
		q.Targets = targets
		got, err := ReadStationWindow(t.Context(), q)
		if !errors.Is(err, environment.ErrReplayUnavailable) || err.Error() != environment.ErrReplayUnavailable.Error() || got.Events != nil {
			t.Fatalf("unavailable = %+v %v", got, err)
		}
	}
}

func TestStationWindowEventBudget(t *testing.T) {
	t.Parallel()
	q, _ := windowRequest(t, 1)
	events := []workflow.StationEvent{
		{Kind: "association", Transition: roam.EventRoam, ObservedAt: q.Start},
		{Kind: "association", Transition: roam.EventReassoc, ObservedAt: q.Start.Add(time.Second)},
	}
	for i := range stationEventLimit + 1 {
		at := q.Start.Add(time.Duration(i+2) * time.Second)
		for _, kind := range []string{"ip_conflict", "association", "absent"} {
			events = append(events, workflow.StationEvent{Kind: kind, ObservedAt: at})
		}
	}
	var got StationWindow
	got.project(events)
	if len(got.Events) != stationEventLimit || got.Events[0].Kind != "roam" || got.Events[1].Kind != "reassoc" || got.Events[2].Kind != "ip_conflict" ||
		got.Conflicts != stationEventLimit+1 || got.Roams != 1 || got.Reassociations != 1 || got.Associations != stationEventLimit+3 || got.Absences != stationEventLimit+1 {
		t.Fatalf("event budget = %+v", got)
	}
}
