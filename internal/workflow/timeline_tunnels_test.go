package workflow_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

type stationHistory struct {
	polls       []tunnelPoll
	edit        func(tunnelPoll, *capture.Capture)
	editReceipt func(tunnelPoll, *cache.Receipt)
}

func (s stationHistory) history() historyFunc {
	v := h3c.New(h3c.Options{})
	return func(_ context.Context, _, _ time.Time,
		visit func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error,
	) error {
		for _, poll := range s.polls {
			d, c := poll.sample()
			if s.edit != nil {
				s.edit(poll, &c)
			}
			dims := []evidence.Dimension{wireless.DimensionClients, wireless.DimensionAccessPoints}
			r := ops.Receipt(d, v, dims, c, cache.SourceCollected, nil)
			if s.editReceipt != nil {
				s.editReceipt(poll, &r)
			}
			if err := visit(poll.batch, poll.clientsAt, d, c, r); err != nil {
				return err
			}
		}
		return nil
	}
}

// Run both consumers against the same synthetic, addressed controller polls.
func (s stationHistory) replay(t *testing.T) (workflow.StationTimeline, roam.Track) {
	t.Helper()
	v := h3c.New(h3c.Options{})
	h := s.history()
	mac := wireless.MAC{2, 0, 0x5e, 0x10, 0, 1}
	p := roam.DefaultParams()
	start := t0.Add(-time.Hour)
	opts := workflow.TimelineOptions{IncludeAbsent: true}
	report, err := opts.Replay(t.Context(), h, v, mac, start, t0, p, map[string]bool{"ac1": true, "ac2": true})
	if err != nil {
		t.Fatal(err)
	}
	tracks, found, err := workflow.Mobility(t.Context(), h, v, start, t0, p, nil)
	if err != nil || !found || len(tracks) != 1 {
		t.Fatalf("tracks=%+v found=%t err=%v", tracks, found, err)
	}
	return report, tracks[0]
}

func TestStationTunnelEvidence(t *testing.T) {
	t.Parallel()
	at := t0.Add(-time.Minute)
	for _, tc := range []struct {
		name    string
		replica bool
	}{
		{name: "verified", replica: true},
		{name: "count drift"},
		{name: "unknown role"},
		{name: "different BSSID"},
		{name: "partial AP table"},
		{name: "AP outside window"},
		{name: "AP reused"},
		{name: "AP digest mismatch"},
		{name: "duplicate AP receipt"},
		{name: "third client claim"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := stationHistory{polls: []tunnelPoll{
				{"one", "2", "Backup", at, at}, {"one", "1", "Master", at, at},
			}}
			if tc.name == "third client claim" {
				h.polls = append(h.polls, tunnelPoll{"one", "3", "", at, at})
			}
			h.edit = func(poll tunnelPoll, c *capture.Capture) {
				if poll.ac == "3" {
					c.Outputs = c.Outputs[:1]
					return
				}
				if poll.ac != "2" {
					return
				}
				o := &c.Outputs[1]
				switch tc.name {
				case "count drift":
					o.Raw = strings.Replace(o.Raw, "APs: 1", "APs: 2", 1)
				case "unknown role":
					o.Raw = strings.Replace(o.Raw, "Backup type: Backup", "Backup type: Unknown", 1)
				case "different BSSID":
					c.Outputs[0].Raw = strings.Replace(c.Outputs[0].Raw, "5e10-0011", "5e10-0012", 1)
				case "partial AP table":
					o.Raw = strings.Replace(o.Raw, "APs: 1", "APs: 100", 1)
				case "AP outside window":
					o.RecordedAt = t0
				}
			}
			h.editReceipt = func(poll tunnelPoll, r *cache.Receipt) {
				if poll.ac != "2" {
					return
				}
				switch tc.name {
				case "AP reused":
					r.Dimensions[1].Source = cache.SourceReused
				case "AP digest mismatch":
					r.Dimensions[1].Commands[0].Digest = evidence.DigestString("other")
				case "duplicate AP receipt":
					r.Dimensions = append(r.Dimensions, r.Dimensions[1])
				}
			}
			report, track := h.replay(t)
			if report.ClientSamples != len(h.polls) || len(report.Events) != len(h.polls) || report.Incomplete == tc.replica {
				t.Fatalf("unexpected coverage %+v", report)
			}
			for _, e := range report.Events {
				wantReplica := tc.replica && e.Controller == "ac2"
				if e.Replica != wantReplica || e.Ambiguous == tc.replica || e.Kind != "association" ||
					e.Transition != "" || !e.SourceDigest.Valid() {
					t.Fatalf("association evidence changed %+v", e)
				}
			}
			want := len(h.polls)
			if tc.replica {
				want = 1
			}
			if track.Sightings != want || track.Insufficient == tc.replica || len(track.Events) != 0 {
				t.Fatalf("unexpected logical track %+v", track)
			}
		})
	}
}

func TestStationTunnelTakeover(t *testing.T) {
	t.Parallel()
	first := t0.Add(-10 * time.Minute)
	next := first.Add(time.Minute)
	last := next.Add(time.Minute)
	for _, tc := range []struct {
		name        string
		emptyBackup bool
	}{
		{name: "both see the client"},
		{name: "only master sees the client", emptyBackup: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := stationHistory{polls: []tunnelPoll{
				{"first", "2", "Backup", first.Add(time.Second), first}, {"first", "1", "Master", first, first},
				{"next", "1", "Backup", next, next}, {"next", "2", "Master", next.Add(time.Second), next},
				{"last", "2", "Master", last, last}, {"last", "1", "Backup", last.Add(time.Second), last},
			}}
			h.edit = func(poll tunnelPoll, c *capture.Capture) {
				if poll.batch == "last" {
					for i := range c.Outputs {
						o := &c.Outputs[i]
						o.Raw = strings.NewReplacer("lobby", "hall", "AP ID: 1", "AP ID: 2",
							"LAB-ONE", "LAB-TWO", "5e10-001", "5e10-002").Replace(o.Raw)
					}
				}
				if tc.emptyBackup && poll.role == "Backup" {
					c.Outputs[0].Raw = "Total number of clients: 0"
				}
			}
			report, track := h.replay(t)
			if report.Incomplete || report.ClientSamples != 6 || len(report.Events) != 6 {
				t.Fatalf("lost physical history %+v", report)
			}
			for _, e := range report.Events {
				want := roam.EventKind("")
				if e.Collection == "last" && e.Controller == "ac2" {
					want = roam.EventRoam
				}
				if e.Ambiguous || e.Transition != want || e.Replica && e.Kind != "association" {
					t.Fatalf("unexpected movement %+v", e)
				}
			}
			if track.Sightings != 3 || track.Insufficient || len(track.Events) != 1 ||
				track.Events[0].Kind != roam.EventRoam || track.Events[0].To.Collection != "last" {
				t.Fatalf("takeover generated a move or hid the next one: %+v", track)
			}
		})
	}
}

func TestStationTunnelWithoutStandbyClients(t *testing.T) {
	t.Parallel()
	first := t0.Add(-10 * time.Minute)
	next := first.Add(time.Minute)
	for _, tc := range []struct {
		name string
		want roam.EventKind
	}{
		{"AP only", ""},
		{"reused clients", ""},
		{"out-of-window clients", ""},
		{"unrelated batch", roam.EventInterAC},
		{"out-of-window AP", roam.EventInterAC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := stationHistory{polls: []tunnelPoll{
				{"one", "1", "Master", first, first}, {"one", "2", "Backup", first, first},
				{"two", "1", "Backup", next, next}, {"two", "2", "Master", next, next},
			}}
			if tc.name == "unrelated batch" {
				h.polls[1].batch, h.polls[2].batch = "other1", "other2"
			}
			h.edit = func(poll tunnelPoll, c *capture.Capture) {
				if poll.role != "Backup" {
					return
				}
				switch tc.name {
				case "out-of-window clients":
					c.Outputs[0].RecordedAt = t0
				case "out-of-window AP":
					c.Outputs[1].RecordedAt = t0
				}
			}
			h.editReceipt = func(poll tunnelPoll, r *cache.Receipt) {
				if poll.role != "Backup" {
					return
				}
				switch tc.name {
				case "reused clients":
					r.Dimensions[0].Source = cache.SourceReused
				case "out-of-window clients":
				default:
					r.Dimensions = r.Dimensions[1:]
				}
			}
			report, track := h.replay(t)
			if report.Incomplete || report.ClientSamples != 2 || len(report.Events) != 2 ||
				track.Sightings != 2 || track.HasGaps || track.Insufficient {
				t.Fatalf("standby inventory changed client coverage: %+v %+v", report, track)
			}
			if got := report.Events[1].Transition; got != tc.want {
				t.Errorf("timeline inferred %q, want %q", got, tc.want)
			}
			if tc.want == "" && len(track.Events) != 0 ||
				tc.want != "" && (len(track.Events) != 1 || track.Events[0].Kind != tc.want) {
				t.Errorf("mobility inferred %d events, want %q", len(track.Events), tc.want)
			}
		})
	}
}

func TestStationRejectsDuplicateClientReceipt(t *testing.T) {
	t.Parallel()
	at := t0.Add(-time.Minute)
	h := stationHistory{polls: []tunnelPoll{
		{"one", "1", "Master", at, at}, {"one", "2", "Backup", at, at},
	}}
	h.editReceipt = func(poll tunnelPoll, r *cache.Receipt) {
		if poll.ac == "2" {
			r.Dimensions = append(r.Dimensions, r.Dimensions[0])
		}
	}
	report, track := h.replay(t)
	if !report.Incomplete || report.ClientSamples != 1 || len(report.Events) != 2 ||
		track.Sightings != 1 || !track.HasGaps || !track.Insufficient {
		t.Fatalf("duplicate claim supplied coverage: incomplete=%v clients=%d gaps=%v", report.Incomplete, report.ClientSamples, track.HasGaps)
	}
	for _, e := range report.Events {
		if e.Replica || e.Controller == "ac2" && (e.Kind != "gap" || e.Gap != "incomplete_dimension" || e.Dimension != wireless.DimensionClients) {
			t.Fatalf("unexpected source: %+v", e)
		}
	}
}

func TestStationInventoryAloneIsNotClientHistory(t *testing.T) {
	t.Parallel()
	at, start := t0.Add(-time.Minute), t0.Add(-time.Hour)
	h := stationHistory{polls: []tunnelPoll{
		{"one", "1", "Master", at, at}, {"one", "2", "Backup", at, at},
	}}
	h.editReceipt = func(_ tunnelPoll, r *cache.Receipt) {
		r.Dimensions = r.Dimensions[1:]
	}
	v, p := h3c.New(h3c.Options{}), roam.DefaultParams()
	mac := wireless.MAC{2, 0, 0x5e, 0x10, 0, 1}
	opts := workflow.TimelineOptions{IncludeAbsent: true}
	tl, err := opts.Replay(t.Context(), h.history(), v, mac, start, t0, p, map[string]bool{"ac1": true, "ac2": true})
	if err != nil || !tl.Incomplete || len(tl.MissingControllers) != 2 || tl.ClientSamples != 0 || len(tl.Events) != 0 {
		t.Fatalf("inventory supplied client evidence: %+v err=%v", tl, err)
	}
	tracks, found, err := workflow.Mobility(t.Context(), h.history(), v, start, t0, p, nil)
	if err != nil || found || len(tracks) != 0 {
		t.Fatalf("inventory supplied mobility: found=%v tracks=%d err=%v", found, len(tracks), err)
	}
}

func TestStationThirdInventoryPreventsSuppression(t *testing.T) {
	t.Parallel()
	at := t0.Add(-time.Minute)
	h := stationHistory{polls: []tunnelPoll{
		{"one", "1", "Master", at, at}, {"one", "2", "Backup", at, at}, {"one", "3", "Backup", at, at},
	}}
	h.editReceipt = func(poll tunnelPoll, r *cache.Receipt) {
		if poll.ac == "3" {
			r.Dimensions = r.Dimensions[1:]
		}
	}
	tl, track := h.replay(t)
	if !tl.Incomplete || tl.ClientSamples != 2 || len(tl.Events) != 2 || !tl.Events[0].Ambiguous ||
		!tl.Events[1].Ambiguous || track.Sightings != 2 || !track.Insufficient {
		t.Fatalf("ignored competing AP inventory: %+v %+v", tl, track)
	}
}

func TestStationTunnelPeers(t *testing.T) {
	t.Parallel()
	first := t0.Add(-10 * time.Minute)
	next := first.Add(time.Minute)
	for _, tc := range []struct {
		name, unpaired, destination string
		want                        roam.EventKind
	}{
		{name: "third AC with same AP name", destination: "3", want: roam.EventInterAC},
		{name: "only first proves the pair", unpaired: "next", destination: "2"},
		{name: "only second proves the pair", unpaired: "first", destination: "2"},
		{name: "unpaired serial missing", unpaired: "next", destination: "2"},
		{name: "unpaired hardware differs", unpaired: "next", destination: "2", want: roam.EventInterAC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := stationHistory{polls: []tunnelPoll{
				{"first", "1", "Master", first, first}, {"first", "2", "Backup", first, first},
				{"next", "1", "Backup", next, next}, {"next", "2", "Master", next, next},
			}}
			if tc.destination == "3" {
				h.polls = append(h.polls, tunnelPoll{"next", "3", "Master", next, next})
			}
			h.edit = func(poll tunnelPoll, c *capture.Capture) {
				to := poll.batch == "next" && poll.ac == tc.destination
				if !to && (poll.batch != "first" || poll.ac != "1") {
					c.Outputs[0].Raw = "Total number of clients: 0"
				}
				ap := &c.Outputs[1]
				if poll.batch == tc.unpaired {
					ap.Raw = strings.Replace(ap.Raw, "Backup type: Backup", "Backup type: Unknown", 1)
				}
				if !to {
					return
				}
				switch tc.name {
				case "third AC with same AP name", "unpaired hardware differs":
					ap.Raw = strings.NewReplacer("LAB-ONE", "LAB-TWO", "5e10-0010", "5e10-0020").Replace(ap.Raw)
				case "unpaired serial missing":
					ap.Raw = strings.Replace(ap.Raw, "LAB-ONE", "unknown", 1)
				}
			}
			report, track := h.replay(t)
			if report.Incomplete || len(report.Events) != len(h.polls) || track.Sightings != 2 || track.Insufficient {
				t.Fatalf("incomplete replay: %+v %+v", report, track)
			}
			for _, e := range report.Events {
				want := roam.EventKind("")
				if e.Collection == "next" && e.Controller == "ac"+tc.destination {
					want = tc.want
				}
				if e.Transition != want {
					t.Errorf("timeline event %+v, want transition %q", e, want)
				}
			}
			if tc.want == "" && len(track.Events) != 0 ||
				tc.want != "" && (len(track.Events) != 1 || track.Events[0].Kind != tc.want) {
				t.Errorf("mobility events %+v, want transition %q", track.Events, tc.want)
			}
		})
	}
}
