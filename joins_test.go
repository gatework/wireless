package wireless_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

func TestSessionMatchAndResolution(t *testing.T) {
	t.Parallel()
	m := mac("0200-5e10-0001")
	a := wireless.NewSnapshot(wireless.Controller{Host: "198.51.100.1"}, time.Time{})
	b := wireless.NewSnapshot(wireless.Controller{Host: "198.51.100.2"}, time.Time{})
	a.Clients = observation(wireless.DimensionClients, wireless.Client{MAC: m, APName: "A", AKM: "802.1x"})
	b.Clients = observation(wireless.DimensionClients, wireless.Client{MAC: m, APName: "B", AKM: "802.1x"})
	a.Dot1X = observation(wireless.DimensionDot1X, wireless.AuthSession{Kind: wireless.AuthDot1X, MAC: m, APName: "A", Username: "alice", IPv4: netip.MustParseAddr("192.0.2.20")})
	ix := wireless.NewIndex(a, b)
	for _, text := range []string{"alice", "192.0.2.20"} {
		r := find(t, ix, text)
		if len(r.Clients) != 1 || r.Clients[0].Controller != a.Controller || len(r.Sessions) != 0 {
			t.Fatalf("%q view = %+v", text, r)
		}
		q, _ := wireless.ParseQuery(text)
		targets := ix.Resolve(q)
		if len(targets) != 1 || !targets[0].Ambiguous || len(wireless.Actionable(targets)) != 0 ||
			!slices.Equal(targets[0].Sources, []wireless.Controller{a.Controller, b.Controller}) {
			t.Errorf("%q targets = %+v", text, targets)
		}
	}
	b.Clients.Facts[0].Username = "bob"
	ix = wireless.NewIndex(a, b)
	for _, text := range []string{"alice", "192.0.2.20", "*0001"} {
		q, _ := wireless.ParseQuery(text)
		targets := ix.Resolve(q)
		if len(targets) != 1 || !targets[0].Ambiguous || len(wireless.Actionable(targets)) != 0 {
			t.Fatalf("%q conflicting identities = %+v", text, targets)
		}
	}
	q, _ := wireless.ParseQuery(m.String())
	if targets := wireless.Actionable(ix.Resolve(q)); len(targets) != 1 || len(targets[0].Online) != 2 {
		t.Errorf("typed MAC = %+v", targets)
	}
}

func TestBlockedOnlyIsAHint(t *testing.T) {
	t.Parallel()
	s := wireless.NewSnapshot(wireless.Controller{}, time.Time{})
	m := mac("0200-5e10-0001")
	s.Blocked = observation(wireless.DimensionBlocked, wireless.BlockedMAC{MAC: m})
	ix := wireless.NewIndex(s)
	q, _ := wireless.ParseQuery("*0001")
	if got := ix.Resolve(q); len(got) != 1 || !got[0].Hint || len(wireless.Actionable(got)) > 0 {
		t.Fatalf("blocked fragment = %+v", got)
	}
	q, _ = wireless.ParseQuery(m.H3C())
	if got := wireless.Actionable(ix.Resolve(q)); len(got) != 1 {
		t.Fatalf("typed MAC = %+v", got)
	}
}

func TestJoinUsesServingBSSAndUniqueSession(t *testing.T) {
	t.Parallel()
	m := mac("0200-5e10-0001")
	bssid := mac("0200-5e20-0001")
	s := wireless.NewSnapshot(wireless.Controller{Host: "198.51.100.1"}, time.Time{})
	c := wireless.Client{MAC: m, APName: "A", RadioID: 1, SSID: "Guest", BSSID: bssid, Channel: 5}
	s.AccessPoints = observation(wireless.DimensionAccessPoints, wireless.AccessPoint{Name: "A", Radios: []wireless.Radio{{ID: 1, Type: "802.11ax(6GHz)"}}})
	s.Clients = observation(wireless.DimensionClients, c)
	cfg := wireless.Configuration{Templates: map[string]wireless.ServiceTemplate{
		"a":   {Name: "a", SSID: "Guest", Enabled: true, Portal: true},
		"z":   {Name: "z", SSID: "Guest", Enabled: true, ClientSecurity: "mac"},
		"off": {Name: "off", SSID: "Off"},
	}}
	s.Configuration = observation(wireless.DimensionConfiguration, cfg)
	for _, ssid := range []string{"Guest", "Off"} {
		if _, ok := cfg.TemplateForSSID(ssid); ok {
			t.Fatalf("matched ambiguous/disabled template %q", ssid)
		}
	}
	view := func() wireless.ClientView { return find(t, wireless.NewIndex(s), m.String()).Clients[0] }
	if v := view(); v.Template != nil || v.Band() != wireless.Band6G {
		t.Fatalf("ambiguous template/6GHz = %+v", v)
	}
	s.BSS = observation(wireless.DimensionBSS, wireless.BSS{BSSID: bssid, Template: "z", SSID: "Guest"})
	s.Dot1X = observation(wireless.DimensionDot1X, wireless.AuthSession{MAC: m, Kind: wireless.AuthDot1X})
	a := wireless.AuthSession{MAC: m, Kind: wireless.AuthMAC, SSID: "Guest", AuthorizedVLAN: 10}
	s.MAC = observation(wireless.DimensionMAC, wireless.AuthSession{MAC: m, Kind: wireless.AuthMAC, SSID: "Old"}, a)
	v := view()
	if got, ok := v.Session(); !ok || got.AuthorizedVLAN != 10 || v.Template == nil || v.Template.Name != "z" || v.Access != wireless.AccessMAC {
		t.Fatalf("BSS/session join = %+v", v)
	}
	s.MAC.Facts = append(s.MAC.Facts, a)
	v = view()
	if _, ok := v.Session(); ok || len(v.MatchingSessions()) != 2 {
		t.Fatal("multiple sessions produced a primary")
	}
}

func TestConflictJoinPreservesCaptureOrder(t *testing.T) {
	t.Parallel()
	m := mac("0200-5e10-0001")
	ip := netip.MustParseAddr("192.0.2.1")
	s := wireless.NewSnapshot(wireless.Controller{Host: "198.51.100.1"}, time.Time{})
	s.Clients = observation(wireless.DimensionClients, wireless.Client{MAC: m, IPv4: ip})
	rows := []wireless.IPConflict{{OldMAC: m}, {IP: ip}, {IP: ip, OldMAC: m, NewMAC: m}, {NewMAC: m}}
	s.Conflicts = observation(wireless.DimensionConflicts, rows...)
	ix := wireless.NewIndex(s)
	got := find(t, ix, m.H3C()).Clients[0]
	if !slices.Equal(got.Conflicts, rows) {
		t.Errorf("joined conflicts %+v", got.Conflicts)
	}
	if len(slices.Collect(ix.ClientsOn(s.Controller.Host))) != 1 || len(slices.Collect(ix.ClientsOn("other"))) != 0 {
		t.Error("controller iteration crossed scope")
	}
}

func TestNameLengthCountsRunes(t *testing.T) {
	t.Parallel()
	q, _ := wireless.ParseQuery("东")
	if !q.MatchName("东") || q.MatchName("东楼") {
		t.Error("one character must only match exactly")
	}
}

func TestConflictingAPAndRadioIdentities(t *testing.T) {
	t.Parallel()
	a := wireless.AccessPoint{Name: "ap", ID: 1, Radios: []wireless.Radio{{ID: 1}, {ID: 1}}}
	b := wireless.AccessPoint{Name: "ap", ID: 2}
	if _, ok := a.Radio(1); ok {
		t.Fatal("ambiguous radio selected")
	}
	for _, aps := range [][]wireless.AccessPoint{{a, b}, {b, a}} {
		s := wireless.NewSnapshot(wireless.Controller{}, time.Time{})
		s.AccessPoints.Facts = aps
		s.Clients.Facts = []wireless.Client{{APName: "ap", RadioID: 1}}
		if _, ok := s.AccessPoint("ap"); ok {
			t.Fatal("ambiguous AP selected")
		}
		for client := range wireless.NewIndex(s).Clients() {
			if client.AP != nil || client.Radio != nil {
				t.Fatal("ambiguous AP enriched client")
			}
		}
	}
	cfg := wireless.Configuration{Groups: map[string]wireless.APGroup{
		"a": {APs: []string{"ap"}, Models: map[string]map[int]wireless.RadioPolicy{"model": {1: {Bandwidth: 20}}}},
		"b": {APs: []string{"ap"}, Models: map[string]map[int]wireless.RadioPolicy{"model": {1: {Bandwidth: 40}}}},
	}}
	if cfg.PolicyFor("", "model", "ap", 1).Bandwidth != 0 || cfg.PolicyFor("b", "model", "ap", 1).Bandwidth != 40 {
		t.Fatal("ambiguous membership or explicit group ignored")
	}
}

func TestAssociationAddress(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"fe80::1%local", "0.0.0.0", "::", "224.0.0.1"} {
		a := netip.MustParseAddr(raw)
		if wireless.AssociationAddress(a, a.BitLen()).IsValid() {
			t.Fatalf("accepted %s", raw)
		}
	}
	ip := netip.MustParseAddr("192.0.2.1")
	if wireless.AssociationAddress(ip, 128).IsValid() || wireless.AssociationAddress(ip, 32) != ip {
		t.Fatal("address family not checked")
	}
}

func TestAuthorizationSeparatesConflictingEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		edit   func(*wireless.Snapshot)
		status wireless.SessionStatus
	}{
		{"user", func(s *wireless.Snapshot) { s.Dot1X.Facts[0].Username = "bob" }, wireless.SessionConflict},
		{"address", func(s *wireless.Snapshot) { s.Dot1X.Facts[0].IPv4 = netip.MustParseAddr("192.0.2.2") }, wireless.SessionConflict},
		{"partial", func(s *wireless.Snapshot) { s.Dot1X.Status = evidence.StatusPartial }, wireless.SessionUnverified},
		{"missing times", func(s *wireless.Snapshot) { s.Dot1X.ObservedAt, s.Clients.ObservedAt = time.Time{}, time.Time{} }, wireless.SessionUnverified},
		{"missing session time", func(s *wireless.Snapshot) { s.Dot1X.ObservedAt = time.Time{} }, wireless.SessionUnverified},
		{"boundary", func(s *wireless.Snapshot) { s.Dot1X.ObservedAt = s.Clients.ObservedAt.Add(30 * time.Minute) }, wireless.SessionUnique},
		{"old", func(s *wireless.Snapshot) { s.Dot1X.ObservedAt = s.Clients.ObservedAt.Add(-31 * time.Minute) }, wireless.SessionUnverified},
		{"duplicate", func(s *wireless.Snapshot) { s.Dot1X.Facts = append(s.Dot1X.Facts, s.Dot1X.Facts[0]) }, wireless.SessionAmbiguous},
		{"matching", func(s *wireless.Snapshot) { s.Dot1X.Facts[0].Username = "ALICE" }, wireless.SessionUnique},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := wireless.NewSnapshot(wireless.Controller{Host: "198.51.100.1"}, time.Now())
			c := wireless.Client{MAC: mac("0200-5e10-0001"), AKM: "802.1x", Username: "alice", IPv4: netip.MustParseAddr("192.0.2.1"), SSID: "Corp", APName: "A"}
			s.Clients = observation(wireless.DimensionClients, c)
			s.Dot1X = observation(wireless.DimensionDot1X, wireless.AuthSession{Kind: wireless.AuthDot1X, MAC: c.MAC, Username: c.Username, IPv4: c.IPv4, SSID: c.SSID, APName: c.APName, AuthorizedVLAN: 42})
			s.Clients.ObservedAt, s.Dot1X.ObservedAt = s.CollectedAt, s.CollectedAt
			tc.edit(s)
			ix := wireless.NewIndex(s)
			v := find(t, ix, c.MAC.String()).Clients[0]
			if _, ok := v.Session(); ok != (tc.status == wireless.SessionUnique) || v.SessionStatus != tc.status || len(v.Sessions) != len(s.Dot1X.Facts) {
				t.Fatalf("view: %+v", v)
			}
			if tc.status == wireless.SessionConflict {
				for _, q := range []string{"bob", "192.0.2.2"} {
					r := find(t, ix, q)
					if len(r.Clients) != 0 || len(r.Sessions) != 0 && r.Sessions[0].Session != &s.Dot1X.Facts[0] {
						t.Fatalf("misjoined %q: %+v", q, r)
					}
				}
				if r := find(t, ix, c.MAC.String()); len(r.Sessions) != 1 {
					t.Fatalf("lost session: %+v", r)
				}
			}
		})
	}
}
