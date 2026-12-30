package wireless_test

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/gatework/wireless"
)

func TestFindMACPreservesControllerAndEvidenceOrder(t *testing.T) {
	t.Parallel()
	m := mac("0200-5e10-0001")
	a := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, time.Time{})
	b := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.2"}, time.Time{})
	a.Dot1X = observation(wireless.DimensionDot1X, wireless.AuthSession{MAC: m, Kind: wireless.AuthDot1X, Username: "old"})
	a.AccessPoints = observation(wireless.DimensionAccessPoints, wireless.AccessPoint{Name: "lobby", MAC: m})
	a.Blocked = observation(wireless.DimensionBlocked, wireless.BlockedMAC{MAC: m})
	b.Clients = observation(wireless.DimensionClients, wireless.Client{MAC: m, APName: "lobby", UserAuth: "802.1x", Username: "active"})
	b.Dot1X = observation(wireless.DimensionDot1X, wireless.AuthSession{MAC: m, Kind: wireless.AuthDot1X, Username: "active"})
	b.MAC = observation(wireless.DimensionMAC, wireless.AuthSession{MAC: m, Kind: wireless.AuthMAC})
	b.AccessPoints = observation(wireless.DimensionAccessPoints, wireless.AccessPoint{Name: "lobby", MAC: m, Radios: []wireless.Radio{{ID: 1, BSSID: m}}})
	b.Conflicts = observation(wireless.DimensionConflicts, wireless.IPConflict{OldMAC: m, NewMAC: m}, wireless.IPConflict{OldMAC: m})
	ix := wireless.NewIndex(a, nil, b)
	got := find(t, ix, m.String())
	if want := find(t, ix, "*0001"); !reflect.DeepEqual(got, want) {
		t.Fatalf("exact and fragment disagree: %+v vs %+v", got, want)
	}
	if len(got.Clients) != 1 || got.Clients[0].AP != &b.AccessPoints.Facts[0] ||
		len(got.Sessions) != 2 || got.Sessions[0].Session != &a.Dot1X.Facts[0] || got.Sessions[1].Session != &b.MAC.Facts[0] ||
		len(got.APs) != 2 || got.APs[0].Controller != a.Controller || got.APs[1].Controller != b.Controller ||
		len(got.Conflicts) != 2 || len(got.Blocked) != 1 || got.Blocked[0].Controller != a.Controller {
		t.Fatalf("incomplete or crossed scope: %+v", got)
	}
	q, _ := wireless.ParseQuery(m.String())
	targets := ix.Resolve(q)
	want := []string{wireless.EvidenceTyped, wireless.EvidenceSession, wireless.EvidenceBlocked, wireless.EvidenceClient}
	if len(targets) != 1 || !slices.Equal(targets[0].Evidence, want) || !slices.Equal(targets[0].Online, []wireless.Controller{b.Controller}) || targets[0].Hint {
		t.Fatalf("target evidence: %+v", targets)
	}
}

func TestDuplicateAssociationCannotOwnSession(t *testing.T) {
	t.Parallel()
	m := mac("0200-5e10-0001")
	s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, time.Time{})
	s.Clients = observation(wireless.DimensionClients, wireless.Client{MAC: m, APName: "A"}, wireless.Client{MAC: m, APName: "B"})
	s.Dot1X = observation(wireless.DimensionDot1X, wireless.AuthSession{MAC: m, Kind: wireless.AuthDot1X, Username: "operator"})
	ix := wireless.NewIndex(s)
	for _, text := range []string{m.String(), "*0001"} {
		r := find(t, ix, text)
		if len(r.Clients) != 2 || len(r.Sessions) != 1 || len(ix.Controllers(m)) != 1 {
			t.Fatalf("%q lost raw evidence: %+v", text, r)
		}
		for i, v := range r.Clients {
			if a, status := v.Authorization(); a != nil || status != wireless.SessionAmbiguous || v.Client != &s.Clients.Facts[i] {
				t.Fatalf("ambiguous row %d got %s %+v", i, status, a)
			}
		}
	}
	if r := find(t, ix, "operator"); len(r.Clients) != 0 || len(r.Sessions) != 1 {
		t.Fatalf("inferred user location %+v", r)
	}
	for _, text := range []string{"operator", "*0001"} {
		q, _ := wireless.ParseQuery(text)
		if targets := ix.Resolve(q); len(targets) != 1 || !targets[0].Ambiguous || len(wireless.Actionable(targets)) != 0 {
			t.Fatalf("actionable ambiguous MAC: %+v", targets)
		}
	}
}

func TestAssociationViewsConcurrent(t *testing.T) {
	t.Parallel()
	ix := fleet()
	for _, text := range []string{"0200-5e10-0001", "alice", "192.0.2.10", "*0001"} {
		t.Run(text, func(t *testing.T) {
			t.Parallel()
			q, _ := wireless.ParseQuery(text)
			for range 12 {
				matches := ix.Find(q)
				if len(matches.Clients) == 0 || len(matches.Clients[0].Sessions) != 1 || matches.Clients[0].Sessions[0] == nil || len(ix.Resolve(q)) == 0 {
					t.Fatal("lost joined data")
				}
				matches.Clients[0].Sessions[0] = nil
				full := matches.Clients[0]
				count := 0
				for v := range ix.AssociationsOn(full.Controller.Host) {
					count++
					if v.Client != full.Client || v.Controller != full.Controller || v.Radio != full.Radio || v.AP != full.AP || v.RadioLoad != full.RadioLoad ||
						v.Sessions != nil || v.Conflicts != nil || v.Elsewhere != nil || v.Config != nil {
						t.Fatalf("incorrect RF view: %+v", v)
					}
					break
				}
				if count != 1 {
					t.Fatal("iteration did not honor scope or early stop")
				}
			}
		})
	}
}

func TestClientTimeFallback(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, at)
	if !s.ClientTime().Equal(at) {
		t.Fatal("missing collection fallback")
	}
	s.Clients.ObservedAt = at.Add(-time.Hour)
	if !s.ClientTime().Equal(s.Clients.ObservedAt) {
		t.Fatal("table time replaced by collection")
	}
}

func TestAddressJoinIdentity(t *testing.T) {
	t.Parallel()
	m := mac("0200-5e10-0001")
	s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, time.Time{})
	mapped := netip.MustParseAddr("::ffff:192.0.2.34")
	s.Clients = observation(wireless.DimensionClients, wireless.Client{MAC: m, IPv4: mapped})
	s.Dot1X = observation(wireless.DimensionDot1X, wireless.AuthSession{MAC: m, Kind: wireless.AuthDot1X, IPv4: mapped.Unmap()})
	s.Conflicts = observation(wireless.DimensionConflicts, wireless.IPConflict{IP: mapped.Unmap()}, wireless.IPConflict{IP: mapped})
	ix := wireless.NewIndex(s)
	q, _ := wireless.ParseQuery(mapped.Unmap().String())
	r := ix.Find(q)
	if subnet := find(t, ix, "::ffff:192.0.2.0/120"); !reflect.DeepEqual(subnet, r) {
		t.Fatalf("mapped subnet disagrees with exact IP: %+v", subnet)
	}
	if len(r.Clients) != 1 || len(r.Clients[0].Conflicts) != 2 || len(r.Conflicts) != 2 || len(wireless.Actionable(ix.Resolve(q))) != 1 {
		t.Fatalf("mapped IPv4 failed join: %+v", r)
	}
}

func TestUnknownKeysNeverIdentifyAnotherRecord(t *testing.T) {
	t.Parallel()
	s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, time.Time{})
	ip := netip.MustParseAddr("192.0.2.40")
	s.Clients = observation(wireless.DimensionClients, wireless.Client{Username: "unidentified", IPv4: ip, IPv4State: wireless.AddressInvalid})
	s.Dot1X = observation(wireless.DimensionDot1X, wireless.AuthSession{Username: "someone", IPv4: ip, IPv4State: wireless.AddressUnknown})
	s.Conflicts = observation(wireless.DimensionConflicts, wireless.IPConflict{IP: ip})
	s.Blocked = observation(wireless.DimensionBlocked, wireless.BlockedMAC{})
	ix := wireless.NewIndex(s)
	if r := find(t, ix, "unidentified"); len(r.Clients) != 1 || len(r.Clients[0].Sessions) != 0 || len(r.Clients[0].Conflicts) != 0 || len(r.Clients[0].Blocked) != 0 || len(ix.Controllers(wireless.MAC{})) != 0 {
		t.Fatalf("unknown keys joined: %+v", r)
	}
	if r := find(t, ix, ip.String()); len(r.Clients)+len(r.Sessions) != 0 || len(r.Conflicts) != 1 {
		t.Fatalf("invalid address used for location: %+v", r)
	}
	q, _ := wireless.ParseQuery(wireless.MAC{}.String())
	if r := ix.Find(q); !r.Empty() || r.Clients == nil || r.Sessions == nil || r.Blocked == nil || r.APs == nil || r.Conflicts == nil || len(ix.Resolve(q)) != 0 {
		t.Fatalf("missing MAC became a lookup: %+v", r)
	}
}

func TestDuplicateAuthenticationNeverResolvesInferredTarget(t *testing.T) {
	t.Parallel()
	s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, time.Time{})
	a := wireless.AuthSession{MAC: mac("0200-5e10-0001"), Kind: wireless.AuthDot1X, Username: "alice", APName: "lobby"}
	b := a
	b.APName = "cafeteria"
	s.Dot1X = observation(wireless.DimensionDot1X, a, b)
	ix := wireless.NewIndex(s)
	q, _ := wireless.ParseQuery("alice")
	if r := ix.Resolve(q); len(r) != 1 || !r[0].Ambiguous || len(r[0].Sources) != 1 || len(wireless.Actionable(r)) != 0 {
		t.Fatalf("duplicate authentication identified an actionable target: %+v", r)
	}
	if r := ix.Find(q); len(r.Sessions) != 2 {
		t.Fatalf("lost raw evidence: %+v", r)
	}
}

func TestDuplicateConfigurationCannotSupplyTemplate(t *testing.T) {
	t.Parallel()
	s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, time.Time{})
	s.Clients = observation(wireless.DimensionClients, wireless.Client{MAC: mac("0200-5e10-0001"), SSID: "office"})
	first := wireless.Configuration{Templates: map[string]wireless.ServiceTemplate{"staff": {Name: "staff", SSID: "office", Enabled: true}}}
	s.Configuration = observation(wireless.DimensionConfiguration, first, wireless.Configuration{})
	if _, ok := s.Config(); ok {
		t.Fatal("picked one of multiple configurations")
	}
	for v := range wireless.NewIndex(s).Clients() {
		if v.Template != nil || v.Config != nil {
			t.Fatal("selected ambiguous policy")
		}
	}
}

func TestRadioLoadNeedsUniqueController(t *testing.T) {
	t.Parallel()
	s := fleet().Snapshots()[0]
	other := wireless.NewSnapshot(wireless.Controller{Host: s.Controller.Host, Name: "other"}, s.CollectedAt)
	if load := wireless.NewIndex(s).RadioLoad(s.Controller.Host, "AP-1", 1); load.Clients != 1 {
		t.Fatal("missing measured load", load)
	}
	for _, snaps := range [][]*wireless.Snapshot{{s, other}, {other, s}} {
		ix := wireless.NewIndex(snaps...)
		if load := ix.RadioLoad(s.Controller.Host, "AP-1", 1); load != (wireless.RadioLoad{}) {
			t.Fatalf("borrowed load from one of two views at the same address: %+v", load)
		}
		if v := ix.ClientLinks(s); len(v) != 2 || v[0].RadioLoad.Clients != 1 {
			t.Fatal("lost load on an explicitly identified snapshot")
		}
	}
}

func TestStationIndexKeepsAdjacentSessionRowsIndependent(t *testing.T) {
	t.Parallel()
	a, b := mac("0200-5e10-0001"), mac("0200-5e10-0002")
	s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, time.Time{})
	x := wireless.AuthSession{MAC: a, Kind: wireless.AuthDot1X, Username: "alice"}
	y := wireless.AuthSession{MAC: b, Kind: wireless.AuthDot1X, Username: "bob"}
	s.Dot1X = observation(wireless.DimensionDot1X, x, y, x)
	s.Clients = observation(wireless.DimensionClients, wireless.Client{MAC: a}, wireless.Client{MAC: b})
	peer := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.2"}, time.Time{})
	peer.Dot1X = observation(wireless.DimensionDot1X, y)
	ix := wireless.NewIndex(s, peer)
	vs := ix.ClientLinks(s)
	if len(vs) != 2 || len(vs[0].Sessions) != 2 || vs[0].Sessions[1] != &s.Dot1X.Facts[2] ||
		len(vs[1].Sessions) != 1 || vs[1].Sessions[0] != &s.Dot1X.Facts[1] {
		t.Fatal("duplicate session overwrote the next station", vs)
	}
	if r := find(t, ix, "bob"); len(r.Clients) != 1 || len(r.Clients[0].Elsewhere) != 0 || len(r.Sessions) != 1 || r.Sessions[0].Controller != peer.Controller {
		t.Fatal("session-only controller became an active source", r)
	}
}

func TestAssociationRequiresAllThreeClocks(t *testing.T) {
	t.Parallel()
	s, _ := tunnelSnapshots()
	s.Dot1X.ObservedAt = s.Clients.ObservedAt.Add(-20 * time.Minute)
	s.Dot1X.Facts[0].ObservedAt = s.Clients.ObservedAt.Add(20 * time.Minute)
	ix := wireless.NewIndex(s)
	q, _ := wireless.ParseQuery("alice")
	r := ix.Find(q)
	if len(r.Clients) != 1 || r.Clients[0].SessionStatus != wireless.SessionUnverified || len(wireless.Actionable(ix.Resolve(q))) != 0 {
		t.Fatal("row and table receipts are forty minutes apart", r)
	}
}

func TestIPv4OwnersPreserveEveryClaimInOrder(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("192.0.2.10")
	mapped := netip.MustParseAddr("::ffff:192.0.2.10")
	a, b := tunnelSnapshots()
	a.Clients.Facts = []wireless.Client{
		{IPv4: ip}, {IPv4: ip, IPv4State: wireless.AddressUnknown},
		{IPv4: mapped}, {IPv4: ip.Next()}, {IPv4: ip, IPv4State: wireless.AddressInvalid},
	}
	b.Clients.Facts = []wireless.Client{{IPv4: mapped}, {IPv4: netip.MustParseAddr("2001:db8::1")}}
	ix := wireless.NewIndex(a, nil, b)
	want := []*wireless.Client{&a.Clients.Facts[0], &a.Clients.Facts[2], &b.Clients.Facts[0]}
	for _, query := range []netip.Addr{ip, mapped} {
		var got []*wireless.Client
		for ctrl, c := range ix.IPv4Owners(query) {
			if (ctrl == b.Controller) != (c == want[2]) {
				t.Fatalf("wrong controller for row %d", len(got))
			}
			got = append(got, c)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("owners %s: got %v, want %v", query, got, want)
		}
		for _, first := range ix.IPv4Owners(query) {
			if first != want[0] {
				t.Fatal("early stop changed order")
			}
			break
		}
	}
	for _, query := range []netip.Addr{{}, netip.MustParseAddr("2001:db8::1"), ip.Prev()} {
		for range ix.IPv4Owners(query) {
			t.Fatal("unexpected owner", query)
		}
	}
}

func TestFindAPExactIdentifiersThatLookLikeAddresses(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"0200-5e10-0001", "02005E100001", "192.0.2.10", "0000-0000-0000"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			q, err := wireless.ParseQuery(name)
			if err != nil || q.Textual() {
				t.Fatal("expected address-shaped input", err)
			}
			s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.3"}, time.Time{})
			s.AccessPoints = observation(wireless.DimensionAccessPoints,
				wireless.AccessPoint{Name: name, State: wireless.APIdle},
				wireless.AccessPoint{Name: "another", Serial: name},
				wireless.AccessPoint{Name: "prefix-" + name},
			)
			ix := wireless.NewIndex(s)
			details, result := ix.FindAPs(q), ix.Find(q)
			if len(details) != 2 || len(result.APs) != 2 || details[0].AP.Name != name || result.APs[1].AP.Serial != name {
				t.Errorf("exact name and serial: got %d details and %d matches", len(details), len(result.APs))
			}
			if !reflect.DeepEqual(ix.Resolve(q), wireless.NewIndex().Resolve(q)) {
				t.Error("AP match became a station target")
			}
		})
	}
}

func TestFindAPNamePreservesStationMatch(t *testing.T) {
	t.Parallel()
	a, _ := tunnelSnapshots()
	m := a.Clients.Facts[0].MAC
	a.AccessPoints.Facts[1].Name = m.H3C()
	r := find(t, wireless.NewIndex(a), m.H3C())
	if len(r.Clients) != 1 || len(r.APs) != 1 || r.APs[0].AP.State != wireless.APIdle {
		t.Fatalf("address hides an exact inventory name: %d clients, %d APs", len(r.Clients), len(r.APs))
	}
}
