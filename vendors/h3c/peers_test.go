package h3c_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestStationAndPeerEvidenceAreIndependent(t *testing.T) {
	t.Parallel()
	const point = "MAC address: 0200-5e10-0001\nAP name: lab-ap\nRadio ID: 1\n"
	const peer = "MAC address: 0200-5e10-0002\nAP name: lab-ap\nRadio ID: 1\n"
	q, _ := wireless.ParseQuery("0200-5e10-0001")
	mac, _ := q.MAC()
	v := h3c.New(h3c.Options{})
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, rows string
		status     evidence.Status
		load       int
	}{
		{"not requested", "", evidence.StatusNotRequested, 0},
		{"missing", "", evidence.StatusFailed, 0},
		{"moved", "MAC address: 0200-5e10-0001\nAP name: other\nRadio ID: 1\n", evidence.StatusPartial, 0},
		{"another radio", "MAC address: 0200-5e10-0001\nAP name: lab-ap\nRadio ID: 2\n", evidence.StatusPartial, 0},
		{"left", peer, evidence.StatusPartial, 0},
		{"duplicates", point + point, evidence.StatusPartial, 0},
		{"unique", point + peer, evidence.StatusComplete, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			scoped := v.ForStation(mac)
			if tc.status == evidence.StatusNotRequested {
				scoped = v.ForStationOnly(mac)
			}
			cmds := scoped.CollectCommands(wireless.DimensionClients, wireless.DimensionDot1X)
			c := capture.Capture{Host: netip.MustParseAddr("192.0.2.1"), Outputs: []capture.Output{
				{Command: cmds[0], Raw: point, RecordedAt: at},
				{Command: cmds[1], Raw: "User MAC address: 0200-5e10-0001\n", RecordedAt: at},
			}}
			if tc.rows != "" {
				c.Outputs = append(c.Outputs, capture.Output{Command: "display wlan client ap lab-ap radio 1 verbose", Raw: tc.rows, RecordedAt: at})
			}
			s := scoped.Decode(c)
			if s.Station == nil || !s.Station.Association.Complete() || s.Station.Peers != tc.status || s.Clients.Status.Complete() != (tc.load > 0 || tc.status == evidence.StatusNotRequested) {
				t.Fatalf("scope=%+v, status=%s", s.Station, s.Clients.Status)
			}
			ix := wireless.NewIndex(s)
			clients := ix.Find(q).Clients
			if len(clients) != 1 || clients[0].RadioLoad.Clients != tc.load || clients[0].SessionStatus != wireless.SessionUnique || ix.RadioLoad(s.Controller.Host, "lab-ap", 1).Clients != tc.load {
				t.Fatalf("inconsistent observation: %+v", clients)
			}
		})
	}
}
