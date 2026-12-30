package workflow_test

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/trend"
	"github.com/gatework/wireless/vendors/h3c"
)

type tunnelPoll struct {
	batch, ac, role  string
	clientsAt, apsAt time.Time
}

func (s tunnelPoll) sample() (device.Device, capture.Capture) {
	d := device.Device{ID: "ac" + s.ac, Mgmt: netip.MustParseAddr("192.0.2." + s.ac), Platform: h3c.Platform, Site: "lab"}
	apID := "1" + s.ac
	role, usage := "", "30"
	if s.role != "" {
		role = "Backup type: " + s.role + "\n"
	}
	if s.role == "Backup" {
		usage = "95"
	}
	ap := "Total number of APs: 1\nAP name: lobby\nAP ID: " + apID +
		"\nMAC address: 0200-5e10-0010\nSerial ID: LAB-ONE\nState: Run\n" + role +
		"Radio 1:\n    State: Up\n    Channel usage(%): " + usage + "\n"
	client := "Total number of clients: 1\nMAC address: 0200-5e10-0001\nSSID: staff\nAP ID: " + apID +
		"\nAP name: lobby\nRadio ID: 1\nBSSID: 0200-5e10-0011\nVLAN ID: 20\nIPv4 address: 192.0.2.50\nRSSI: 30\n"
	return d, capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
		{Command: h3c.CommandClients, Raw: client, RecordedAt: s.clientsAt},
		{Command: h3c.CommandAccessPoints, Raw: ap, RecordedAt: s.apsAt},
	}}
}

func replayTunnelTrend(t *testing.T, by trend.GroupBy, history stationHistory) trend.Report {
	t.Helper()
	v := h3c.New(h3c.Options{})
	opts := trend.Options{
		Window: time.Hour, End: t0, GroupBy: by,
		Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams(),
	}
	r, err := workflow.Trend(t.Context(), history.history(), v, opts, map[string]bool{"ac1": true, "ac2": true})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTrendCountsMatchedTunnelsOnce(t *testing.T) {
	t.Parallel()
	first := t0.Add(-10 * time.Minute)
	next := first.Add(2 * time.Minute)
	polls := []tunnelPoll{
		{"first", "2", "Backup", first.Add(time.Second), first},
		{"first", "1", "Master", first, first},
		{"next", "1", "Master", next, next},
		{"next", "2", "Backup", next.Add(time.Second), next},
	}
	for _, by := range []trend.GroupBy{trend.BySite, trend.BySSID, trend.ByAP} {
		t.Run(string(by), func(t *testing.T) {
			t.Parallel()
			r := replayTunnelTrend(t, by, stationHistory{polls: polls})
			c := r.Current
			if c.ClientSamples != 4 || c.APSamples != 4 || len(c.Reasons) > 0 || len(c.Controllers) != 2 {
				t.Fatalf("physical coverage lost or ambiguous: %+v", c)
			}
			if r.Total != 1 || len(r.Groups) != 1 || by == trend.ByAP && r.Groups[0].Controller != "ac1" {
				t.Fatalf("unexpected groups: %+v", r.Groups)
			}
			g := r.Groups[0]
			m := g.Current
			if m.Stations != 2 || m.Measured != 2 || m.LoadSamples != 2 || m.Busy != 0 || m.Samples != 2 ||
				m.Peak == nil || *m.Peak != 1 || m.StationHours != (2*time.Minute).Hours() || m.InterAC != 0 {
				t.Fatalf("unexpected tunnel metrics: %+v", m)
			}
			if len(g.Hourly) != 1 || g.Hourly[0].Metrics.Stations != 2 || g.Hourly[0].Metrics.Measured != 2 {
				t.Fatalf("unexpected hourly metrics: %+v", g.Hourly)
			}
		})
	}
}

func TestTrendKeepsIndependentTunnels(t *testing.T) {
	t.Parallel()
	at := t0.Add(-time.Hour)
	before := at.Add(-time.Second)
	for _, tc := range []struct {
		name              string
		polls             []tunnelPoll
		previous, current int
		ambiguous         bool
	}{
		{
			name: "unknown role", polls: []tunnelPoll{{"one", "1", "", at, at}, {"one", "2", "", at, at}},
			current: 2, ambiguous: true,
		},
		{
			name: "different batches", polls: []tunnelPoll{{"one", "1", "Master", at, at}, {"two", "2", "Backup", at, at}},
			current: 2,
		},
		{
			name: "different periods", polls: []tunnelPoll{{"one", "1", "Master", before, before}, {"one", "2", "Backup", at, at}},
			previous: 1, current: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := replayTunnelTrend(t, trend.BySite, stationHistory{polls: tc.polls})
			if len(r.Groups) != 1 || slices.Contains(r.Current.Reasons, "ambiguous_station") != tc.ambiguous {
				t.Fatalf("unexpected coverage: %+v", r)
			}
			g := r.Groups[0]
			if g.Previous.Stations != tc.previous || g.Previous.Measured != tc.previous ||
				g.Current.Stations != tc.current || g.Current.Measured != tc.current {
				t.Fatalf("lost independent samples: %+v", g)
			}
		})
	}
}

func TestTrendTunnelRoleChange(t *testing.T) {
	t.Parallel()
	first := t0.Add(-10 * time.Minute)
	next := first.Add(2 * time.Minute)
	last := next.Add(2 * time.Minute)
	r := replayTunnelTrend(t, trend.BySite, stationHistory{polls: []tunnelPoll{
		{"first", "1", "Master", first, first}, {"first", "2", "Backup", first, first},
		{"next", "1", "Backup", next, next}, {"next", "2", "Master", next, next},
		{"last", "2", "Master", last, last}, {"last", "1", "Backup", last, last},
	}})
	m := r.Groups[0].Current
	if m.Stations != 3 || m.Measured != 3 || m.Roams+m.InterAC+m.PingPong != 0 ||
		m.StationHours != last.Sub(next).Hours() {
		t.Fatalf("role change became a station move or broke later continuity: %+v", m)
	}
}

func TestTrendPartialTablePeriods(t *testing.T) {
	t.Parallel()
	split := t0.Add(-time.Hour)
	for _, tc := range []struct {
		name              string
		clientAt, apAt    time.Time
		previous, current int
	}{
		{"separate windows", split.Add(-time.Second), split, 1, 1},
		{"same window", split, split.Add(time.Second), 0, 1},
		{"AP outside", split, t0, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := stationHistory{
				polls: []tunnelPoll{{"partial", "1", "Master", tc.clientAt, tc.apAt}},
				editReceipt: func(_ tunnelPoll, r *cache.Receipt) {
					for i := range r.Dimensions {
						r.Dimensions[i].Status = evidence.StatusPartial
					}
				},
			}
			r := replayTunnelTrend(t, trend.BySite, h)
			if r.Previous.Skipped != tc.previous || r.Current.Skipped != tc.current ||
				r.Previous.ClientSamples+r.Current.ClientSamples+r.Previous.APSamples+r.Current.APSamples != 0 {
				t.Fatalf("unexpected coverage: %+v %+v", r.Previous, r.Current)
			}
		})
	}
}

func TestTrendRejectsDuplicateDimension(t *testing.T) {
	t.Parallel()
	at := t0.Add(-time.Minute)
	for _, tc := range []struct {
		name         string
		repeat       int
		clients, aps int
		ambiguous    bool
	}{
		{"clients", 0, 1, 2, false},
		{"access points", 1, 2, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := stationHistory{polls: []tunnelPoll{
				{"one", "1", "Master", at, at}, {"one", "2", "Backup", at, at},
			}}
			h.editReceipt = func(poll tunnelPoll, r *cache.Receipt) {
				if poll.ac == "2" {
					r.Dimensions = append(r.Dimensions, r.Dimensions[tc.repeat])
				}
			}
			r := replayTunnelTrend(t, trend.BySite, h)
			c := r.Current
			if c.ClientSamples != tc.clients || c.APSamples != tc.aps || c.Skipped != 1 ||
				!slices.Contains(c.Reasons, "incomplete_dimension") || slices.Contains(c.Reasons, "ambiguous_station") != tc.ambiguous {
				t.Fatalf("ambiguous receipt accepted or independent evidence lost: %+v", c)
			}
			if m := r.Groups[0].Current; m.Stations != tc.clients || m.Measured != 1 {
				t.Fatalf("incorrect replica count: %+v", m)
			}
		})
	}
}

func TestTrendPartialClaimOrder(t *testing.T) {
	t.Parallel()
	at := t0.Add(-time.Minute)
	next := at.Add(30 * time.Second)
	for _, order := range []string{"first", "last"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			h := stationHistory{polls: []tunnelPoll{
				{"one", "1", "Master", at, at}, {"one", "2", "Backup", at, at}, {"one", "3", "", at, at},
				{"next", "1", "Master", next, next}, {"next", "2", "Backup", next, next},
			}}
			if order == "first" {
				h.polls[0], h.polls[2] = h.polls[2], h.polls[0]
			}
			h.edit = func(poll tunnelPoll, c *capture.Capture) {
				if poll.ac == "3" {
					c.Outputs = c.Outputs[:1]
					c.Outputs[0].Raw = strings.Replace(c.Outputs[0].Raw, "clients: 1", "clients: 100", 1)
				}
			}
			r := replayTunnelTrend(t, trend.BySite, h)
			m := r.Groups[0].Current
			// The first sweep has a competing claim. The next can again
			// count a single confirmed association.
			if m.Stations != 3 || m.Measured != 2 || m.StationHours != 0 || r.Current.Skipped != 1 {
				t.Fatalf("unexpected impact of a partial third claim: %+v", m)
			}
		})
	}
}

func TestTrendRejectsConflictingPolls(t *testing.T) {
	t.Parallel()
	at := t0.Add(-time.Minute)
	for _, tc := range []struct {
		name      string
		dimension evidence.Dimension
	}{
		{"clients", wireless.DimensionClients},
		{"access points", wireless.DimensionAccessPoints},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v := h3c.New(h3c.Options{})
			h := stationHistory{polls: []tunnelPoll{
				{"first", "1", "Master", at, at}, {"same", "1", "Master", at, at}, {"conflicting", "1", "Master", at, at},
			}}
			h.edit = func(poll tunnelPoll, c *capture.Capture) {
				if poll.batch != "conflicting" {
					return
				}
				if tc.dimension == wireless.DimensionClients {
					o := &c.Outputs[0]
					o.Raw = strings.Replace(o.Raw, "lobby", "east", 1)
				} else {
					o := &c.Outputs[1]
					o.Raw = strings.Replace(o.Raw, "Master", "Backup", 1)
				}
			}
			opts := trend.Options{
				Window: time.Hour, End: t0, GroupBy: trend.BySite,
				Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams(),
			}
			r, err := workflow.Trend(t.Context(), h.history(), v, opts, nil)
			if err == nil || r.Total != 0 || len(r.Groups) != 0 {
				t.Fatalf("contradictory samples counted: groups=%d err=%v", len(r.Groups), err)
			}
		})
	}
}
