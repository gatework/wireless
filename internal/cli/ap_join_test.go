package cli

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
)

func TestAPDetailsRejectConflictingJoins(t *testing.T) {
	t.Parallel()
	valid := wireless.AccessPoint{ID: 1, Name: "lab-a", State: wireless.APRun, Radios: []wireless.Radio{{ID: 1, Up: true, Channel: 6, Bandwidth: "40MHz"}}}
	query, _ := wireless.ParseQuery("lab")
	for _, tc := range []struct {
		name     string
		aps      []wireless.AccessPoint
		clientID int
	}{
		{"name collision", []wireless.AccessPoint{valid, {ID: 2, Name: "lab-a"}}, 1},
		{"ID collision", []wireless.AccessPoint{valid, {ID: 1, Name: "lab-b"}}, 1},
		{"replacement", []wireless.AccessPoint{valid}, 2},
		{"radio collision", []wireless.AccessPoint{{ID: 1, Name: "lab-a", State: wireless.APRun, Radios: []wireless.Radio{valid.Radios[0], valid.Radios[0]}}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, time.Time{})
			s.AccessPoints.Facts = tc.aps
			s.Configuration.Facts = []wireless.Configuration{{}}
			s.Configuration.Status = evidence.StatusComplete
			s.BSS.Facts = []wireless.BSS{{APName: "lab-a", RadioID: 1}}
			for i := range 4 {
				s.Clients.Facts = append(s.Clients.Facts, wireless.Client{APName: "lab-a", APID: tc.clientID, RadioID: 1, MAC: wireless.MAC{2, 0, 0, 0, 0, byte(i + 1)}, RSSI: 10})
			}
			ix := wireless.NewIndex(s)
			got := ix.FindAPs(query)
			if len(got) != len(tc.aps) {
				t.Fatalf("lost raw AP claims: %+v", got)
			}
			for _, d := range got {
				if !d.APConflict || len(d.Clients)+len(d.BSS) != 0 {
					t.Fatalf("ambiguous join: %+v", d)
				}
			}
			channels, coverage := channelPlan(ix, wireless.BandUnset)
			if !coverage.conflict || len(channels)+len(apQuality(ix, quality.DefaultProfile()))+len(policyIssues(ix)) != 0 {
				t.Fatal("ambiguous AP inferred RF results")
			}
		})
	}
}

func TestAPDetailsRespectControllerAndWeakFilter(t *testing.T) {
	t.Parallel()
	var snapshots []*wireless.Snapshot
	for i := range 2 {
		s := wireless.NewSnapshot(wireless.Controller{Host: fmt.Sprintf("192.0.2.%d", i+1)}, time.Time{})
		s.AccessPoints.Facts = []wireless.AccessPoint{{ID: 1, Name: "lab"}}
		s.BSS.Facts = []wireless.BSS{{APName: "lab", SSID: s.Controller.Host}}
		for _, rssi := range []int{0, 18, 25, 11} {
			s.Clients.Facts = append(s.Clients.Facts, wireless.Client{APName: "lab", APID: 1, RSSI: rssi})
		}
		snapshots = append(snapshots, s)
	}
	q, _ := wireless.ParseQuery("lab")
	found := wireless.NewIndex(snapshots...).FindAPs(q)
	if len(found) != 2 {
		t.Fatalf("wrong AP count: %d", len(found))
	}
	for i := range found {
		d := &found[i]
		orderAPClients(d, 20)
		if d.APConflict || len(d.BSS) != 1 || d.BSS[0].SSID != d.Controller.Host || len(d.Clients) != 2 || d.Clients[0].Controller.Host != d.Controller.Host || d.Clients[0].Client.RSSI != 11 || d.Clients[1].Client.RSSI != 18 {
			t.Fatalf("unexpected join %+v", d)
		}
	}
}

func BenchmarkFindAPDetails(b *testing.B) {
	s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, time.Time{})
	for i := range 500 {
		name := fmt.Sprintf("office-%d", i)
		s.AccessPoints.Facts = append(s.AccessPoints.Facts, wireless.AccessPoint{ID: i + 1, Name: name})
		s.BSS.Facts = append(s.BSS.Facts, wireless.BSS{APName: name})
		for j := range 10 {
			s.Clients.Facts = append(s.Clients.Facts, wireless.Client{APName: name, APID: i + 1, MAC: wireless.MAC{2, 0, 0, byte(i >> 8), byte(i), byte(j + 1)}})
		}
	}
	ix := wireless.NewIndex(s)
	q, _ := wireless.ParseQuery("office")
	b.ReportAllocs()
	for b.Loop() {
		if got := ix.FindAPs(q); len(got) != 500 || len(got[0].Clients) != 10 {
			b.Fatal("missing AP details")
		}
	}
}

func TestUnknownAPMeasurements(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	a := app{env: Env{Stdout: &out}}
	ap := &wireless.AccessPoint{Name: "lab", EchoLossUnknown: true, EchoRequests: 12, Radios: []wireless.Radio{{ID: 1, StateUnknown: true}, {ID: 2, Up: true, AdminUp: new(true), AdministrativeOnly: true}}}
	if err := a.renderAP(apDetail{AP: ap}); err != nil {
		t.Fatal(err)
	}
	if text := out.String(); strings.Contains(text, "Down") || strings.Contains(text, "0 dBm") || !strings.Contains(text, apAdminEnabled) || !strings.Contains(text, "Echo 丢失 -") {
		t.Fatalf("invented AP measurements: %s", text)
	}
	c := wireless.APCapacity{Licenses: 20, LicensesRemainingUnknown: true}
	if licenseCell(c) != "-/20" {
		t.Fatal("missing remaining licenses became zero")
	}
	c.LicensesRemainingUnknown = false
	if licenseCell(c) != "0/20" {
		t.Fatal("real zero was hidden")
	}
}
