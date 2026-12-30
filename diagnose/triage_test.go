package diagnose_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
)

func TestSymptomPriority(t *testing.T) {
	t.Parallel()
	r := diagnose.Report{Findings: []diagnose.Finding{
		{Code: diagnose.CodeRandomizedMAC, Level: diagnose.LevelInfo},
		{Code: diagnose.CodeQuality, Level: diagnose.LevelWarn},
		{Code: diagnose.CodeNoIPv4, Level: diagnose.LevelFail},
		{Code: diagnose.CodeEchoLoss, Level: diagnose.LevelWarn},
		{Code: diagnose.CodePingPong, Level: diagnose.LevelWarn},
		{Code: diagnose.CodeNoSession, Level: diagnose.LevelWarn},
	}}
	before := slices.Clone(r.Findings)
	for _, tc := range []struct {
		symptom diagnose.Symptom
		first   diagnose.Code
	}{
		{diagnose.SymptomAuto, diagnose.CodeNoIPv4},
		{diagnose.SymptomSlow, diagnose.CodeQuality},
		{diagnose.SymptomConnect, diagnose.CodeNoSession},
		{diagnose.SymptomDisconnect, diagnose.CodeEchoLoss},
		{diagnose.SymptomRoam, diagnose.CodePingPong},
		{diagnose.SymptomAddress, diagnose.CodeNoIPv4},
	} {
		t.Run(string(tc.symptom), func(t *testing.T) {
			t.Parallel()
			got := tc.symptom.Prioritize(r.Findings)
			if len(got) != len(before) || got[0].Code != tc.first || !slices.Equal(r.Findings, before) {
				t.Fatalf("unexpected priority or mutation: %+v", got)
			}
			got[0].Code = ""
			if !slices.Equal(r.Findings, before) {
				t.Fatal("priority view aliases original findings")
			}
		})
	}
	if diagnose.Symptom("typo").Valid() {
		t.Fatal("unrecognized symptom accepted")
	}
}

func TestConnectPrioritizesObservedAddressFailure(t *testing.T) {
	t.Parallel()
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c := wireless.Client{MAC: mac("0200-5e10-0001"), AKM: "802.1x", VLAN: 20, Online: time.Hour, IPv4State: wireless.AddressAbsent}
	for _, gap := range []diagnose.Code{diagnose.CodeUnverifiedSession, diagnose.CodeAmbiguousSession} {
		ix, v := station(c, func(s *wireless.Snapshot) {
			session := wireless.AuthSession{Kind: wireless.AuthDot1X, MAC: c.MAC}
			s.Dot1X.Facts = []wireless.AuthSession{session}
			if gap == diagnose.CodeUnverifiedSession {
				s.Dot1X.ObservedAt = s.Clients.ObservedAt.Add(-time.Hour)
			} else {
				s.Dot1X.Facts = append(s.Dot1X.Facts, session)
			}
		})
		r := d.Client(ix, &v, nil)
		lead := diagnose.SymptomConnect.Prioritize(r.Findings)
		if len(lead) < 2 || lead[0].Code != diagnose.CodeNoIPv4 || lead[1].Code != gap {
			t.Errorf("%s: missing evidence outranked the observed address condition: %+v", gap, lead)
		}
	}
	linkLocal := diagnose.Finding{Code: diagnose.CodeLinkLocal, Level: diagnose.LevelFail}
	uncertain := diagnose.Finding{Code: diagnose.CodeUnverifiedSession, Level: diagnose.LevelInfo}
	got := diagnose.SymptomConnect.Prioritize([]diagnose.Finding{uncertain, linkLocal})
	if got[0] != linkLocal || !diagnose.SymptomConnect.Relevant(linkLocal) || !diagnose.SymptomConnect.Relevant(uncertain) {
		t.Errorf("unexpected connection evidence ordering: %v", got)
	}
}

func TestRadioComparison(t *testing.T) {
	t.Parallel()
	opts := diagnose.DefaultOptions()
	opts.Roaming.StickyRSSI = 24
	d, err := diagnose.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	target := wireless.Client{MAC: mac("0200-5e10-0001"), APName: "AP-1", RadioID: 1, RSSI: 18}
	for _, tc := range []struct {
		name  string
		edit  func(*wireless.Snapshot)
		known bool
	}{
		{"complete", nil, true},
		{"stale inventory", func(s *wireless.Snapshot) { s.AccessPoints.ObservedAt = s.AccessPoints.ObservedAt.Add(-time.Hour) }, false},
		{"partial clients", func(s *wireless.Snapshot) { s.Clients.Status = evidence.StatusPartial }, false},
		{"point lookup without peers", func(s *wireless.Snapshot) {
			s.Station = &wireless.StationCoverage{MAC: target.MAC, Association: evidence.StatusComplete, ObservedAt: s.Clients.ObservedAt}
		}, false},
		{"verified peer listing", func(s *wireless.Snapshot) {
			s.Station = &wireless.StationCoverage{MAC: target.MAC, Association: evidence.StatusComplete, ObservedAt: s.Clients.ObservedAt, Peers: evidence.StatusComplete}
		}, true},
		{"duplicate peer", func(s *wireless.Snapshot) {
			s.Clients.Facts = append(s.Clients.Facts, s.Clients.Facts[1])
		}, false},
		{"uncertain table size", func(s *wireless.Snapshot) {
			s.Clients.Issues = []evidence.Issue{{}}
		}, false},
		{"ambiguous AP", func(s *wireless.Snapshot) {
			s.AccessPoints.Facts = append(s.AccessPoints.Facts, s.AccessPoints.Facts[0])
		}, false},
		{"down radio", func(s *wireless.Snapshot) { s.AccessPoints.Facts[0].Radios[0].Up = false }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ix, v := station(target, func(s *wireless.Snapshot) {
				for i, rssi := range []int{23, 24, 0, 12} {
					c := target
					c.MAC[5], c.RSSI = byte(i+2), rssi
					if i == 3 {
						c.RadioID = 2
					}
					s.Clients.Facts = append(s.Clients.Facts, c)
				}
				if tc.edit != nil {
					tc.edit(s)
				}
			})
			got, ok := d.CompareRadio(ix, &v)
			if ok != tc.known || ok && (got.Clients != 4 || got.Scored != 2 || got.Weak != 1 || got.WeakBelow != 24 ||
				!got.Busy || !got.UsageKnown || got.Usage != 85 || got.MeanQuality <= 0) {
				t.Fatalf("got %+v known=%v", got, ok)
			}
		})
	}
}

func TestRadioComparisonUnknownUsageAndOtherControllers(t *testing.T) {
	t.Parallel()
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	target := wireless.Client{MAC: mac("0200-5e10-0001"), APName: "AP-1", RadioID: 1, RSSI: 25}
	other := target
	other.MAC[5]++
	remote, _ := station(other, func(s *wireless.Snapshot) { s.Controller.Host = "198.51.100.2" })
	for _, tc := range []struct {
		name  string
		known bool
	}{
		{"unmeasured", false}, {"measured zero", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			local, v := station(target, func(s *wireless.Snapshot) {
				radio := &s.AccessPoints.Facts[0].Radios[0]
				radio.Usage, radio.UsageUnknown = 0, !tc.known
			})
			ix := wireless.NewIndex(local.Snapshots()[0], remote.Snapshots()[0])
			r, ok := d.CompareRadio(ix, &v)
			if !ok || r.Clients != 1 || r.Scored != 0 || r.UsageKnown != tc.known || r.Busy {
				t.Fatalf("unexpected local evidence: %+v known=%v", r, ok)
			}
		})
	}
}
