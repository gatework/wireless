package workflow_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/trend"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestTimelineSweepCoverage(t *testing.T) {
	t.Parallel()
	a, b, c, d := t0.Add(-5*time.Minute), t0.Add(-4*time.Minute), t0.Add(-3*time.Minute), t0.Add(-2*time.Minute)
	h := stationHistory{polls: []tunnelPoll{
		{"first", "1", "Master", a, a}, {"first", "2", "Backup", a, a},
		{"partial", "1", "Master", b, b},
		{"next", "1", "Master", c, c}, {"next", "2", "Backup", c, c},
		{"last", "1", "Master", d, d}, {"last", "2", "Backup", d, d},
	}}
	h.edit = func(poll tunnelPoll, c *capture.Capture) {
		if poll.ac == "2" {
			c.Outputs[0].Raw = "Total number of clients: 0"
			return
		}
		if poll.batch == "partial" || poll.batch == "last" {
			for i := range c.Outputs {
				c.Outputs[i].Raw = strings.NewReplacer("lobby", "court", "AP ID: 11", "AP ID: 31", "LAB-ONE", "LAB-NEW", "5e10-0010", "5e10-0031").Replace(c.Outputs[i].Raw)
			}
		}
	}
	mac := wireless.MAC{2, 0, 0x5e, 0x10, 0, 1}
	tl, err := workflow.Timeline(t.Context(), h.history(), h3c.New(h3c.Options{}), mac, t0.Add(-time.Hour), t0, roam.DefaultParams(), map[string]bool{"ac1": true, "ac2": true})
	if err != nil || !tl.Incomplete {
		t.Fatalf("missing controller hidden, err=%v incomplete=%v", err, tl.Incomplete)
	}
	if len(tl.Events) != 4 || tl.Events[3].Transition != roam.EventRoam || tl.Events[1].Gap != "incomplete_controller_sweep" || !slices.Equal(tl.MissingControllers, []string{"ac2"}) {
		t.Fatalf("unexpected coverage: %+v", tl)
	}
	for _, e := range tl.Events {
		if e.Collection != "last" && e.Transition != "" {
			t.Errorf("unexpected %s from %s", e.Transition, e.Collection)
		}
	}

	var expected []string
	for _, p := range h.polls[:2] {
		d, _ := p.sample()
		expected = append(expected, cache.DeviceKey(d, ""))
	}
	tracks, found, err := workflow.MobilityInScope(t.Context(), h.history(), h3c.New(h3c.Options{}), t0.Add(-time.Hour), t0, roam.DefaultParams(), nil, expected)
	if err != nil || !found || len(tracks) != 1 || !tracks[0].HasGaps || len(tracks[0].Events) != 1 || tracks[0].Events[0].To.Collection != "last" {
		t.Fatalf("mobility bridged gap: %+v, err=%v", tracks, err)
	}
	report := replayTunnelTrend(t, trend.BySite, h)
	if !slices.Contains(report.Current.Reasons, "incomplete_controller_sweep") || len(report.Groups) != 1 || report.Groups[0].Current.Roams != 1 {
		t.Fatalf("trend bridged gap: %+v", report)
	}
}
