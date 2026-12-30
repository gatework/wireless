package cli

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
)

func TestRFRequiresComparableObservations(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name                       string
		clientAge, policyAge       time.Duration
		idle, adminOnly            bool
		ranked, policies, channels int
	}{
		{"boundary", 30 * time.Minute, 30 * time.Minute, false, false, 1, 1, 1},
		{"unrelated client", 30*time.Minute + time.Second, 0, false, false, 0, 1, 1},
		{"unrelated policy", 0, time.Hour, false, false, 1, 0, 1},
		{"inactive AP", 0, 0, true, false, 0, 0, 0},
		{"admin is not operational", 0, 0, false, true, 1, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, at)
			s.AccessPoints.ObservedAt, s.AccessPoints.Status = at, evidence.StatusComplete
			s.Clients.ObservedAt, s.Clients.Status = at.Add(-tc.clientAge), evidence.StatusComplete
			s.Configuration.ObservedAt, s.Configuration.Status = at.Add(-tc.policyAge), evidence.StatusComplete
			s.Configuration.Facts = []wireless.Configuration{{}}
			state := wireless.APRun
			if tc.idle {
				state = wireless.APIdle
			}
			s.AccessPoints.Facts = []wireless.AccessPoint{{ID: 1, Name: "lab", State: state, Radios: []wireless.Radio{
				{ID: 1, Channel: 6, Type: "802.11ax(2.4GHz)", Bandwidth: "40MHz", Up: true, AdministrativeOnly: tc.adminOnly, NoiseFloor: -70, Usage: 97},
			}}}
			for i := range 3 {
				s.Clients.Facts = append(s.Clients.Facts, wireless.Client{MAC: wireless.MAC{2, 0, 0, 0, 0, byte(i + 1)}, APName: "lab", APID: 1, RadioID: 1, Channel: 36, RSSI: 35, SSID: "lab"})
			}
			ix := wireless.NewIndex(s)
			if got := apQuality(ix, quality.DefaultProfile()); len(got) != tc.ranked {
				t.Errorf("AP rank %+v", got)
			}
			if got := ssidStats(ix); len(got) != 1 || got[0].Band24 != 3*tc.ranked || got[0].Band5 != 3*(1-tc.ranked) {
				t.Errorf("bands %+v", got)
			}
			if got := policyIssues(ix); len(got) != tc.policies {
				t.Errorf("policy comparisons %+v", got)
			}
			if got, coverage := channelPlan(ix, wireless.BandUnset); len(got) != tc.channels || (coverage.unknown > 0) != tc.adminOnly {
				t.Errorf("channels %+v, coverage %+v", got, coverage)
			}
			for v := range ix.Clients() {
				if v.Radio == nil || v.AP == nil {
					t.Fatal("discarded the raw association")
				}
			}
		})
	}
}
