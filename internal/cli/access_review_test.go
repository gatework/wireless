package cli

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/conflict"
)

func TestAccessReviewRequiresKnownAuthenticator(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 12, 11, 0, 0, 0, time.UTC)
	m, _ := wireless.ParseMAC("0200-5e10-0001")
	snapshot := func(host, akm string) *wireless.Snapshot {
		s := wireless.NewSnapshot(wireless.Controller{Host: host}, at)
		s.Clients.Status, s.Clients.ObservedAt = evidence.StatusComplete, at
		s.Clients.Facts = []wireless.Client{{MAC: m, AKM: akm, SSID: "lab", VLAN: 20}}
		s.Dot1X.Status, s.Dot1X.ObservedAt = evidence.StatusComplete, at
		s.Dot1X.Facts = []wireless.AuthSession{{Kind: wireless.AuthDot1X, MAC: m, SSID: "lab", AuthorizedVLAN: 30}}
		return s
	}
	unknown := snapshot("192.0.2.1", "")
	known := snapshot("192.0.2.2", "802.1x")
	stale := snapshot("192.0.2.3", "802.1x")
	stale.Dot1X.ObservedAt = at.Add(-time.Hour)
	matched := snapshot("192.0.2.4", "802.1x")
	matched.Dot1X.Facts[0].AuthorizedVLAN = 20
	ix := wireless.NewIndex(unknown, known, stale, matched)
	var out bytes.Buffer
	a := app{env: Env{Stdout: &out}}
	views := (sessionFilter{}).views(ix.Snapshots())
	got := a.sessionOverview(ix, views)
	if got[&unknown.Dot1X.Facts[0]] != "" || got[&stale.Dot1X.Facts[0]] != "" ||
		got[&known.Dot1X.Facts[0]] != authMismatch || got[&matched.Dot1X.Facts[0]] != authMatched ||
		!strings.Contains(out.String(), "唯一关联 2（其中授权 VLAN 差异 1）") || !strings.Contains(out.String(), "待核实 2") {
		t.Fatalf("session evidence mixed across controllers: %s", out.String())
	}
}

func TestAccessReviewAddressCoverage(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 12, 11, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("198.51.100.20")
	m1, _ := wireless.ParseMAC("0200-5e10-0001")
	m2, _ := wireless.ParseMAC("0200-5e10-0002")
	m3, _ := wireless.ParseMAC("0200-5e10-0003")
	owner := wireless.Client{MAC: m1, IPv4: ip}
	missing := wireless.Client{MAC: m2, IPv4State: wireless.AddressUnknown}
	for _, tc := range []struct {
		name string
		rows []wireless.Client
		want string
	}{
		{"unknown address", []wireless.Client{missing}, accessUnknown},
		{"unknown second address", []wireless.Client{owner, missing}, accessUnknown},
		{"invalid second address", []wireless.Client{owner, {MAC: m2, IPv4State: wireless.AddressInvalid}}, accessUnknown},
		{"unknown owner", []wireless.Client{owner, {IPv4: ip}}, accessUnknown},
		{"observed absence", []wireless.Client{{MAC: m1, IPv4State: wireless.AddressAbsent}}, accessNone},
		{"one address", []wireless.Client{owner, {MAC: m2, IPv4State: wireless.AddressAbsent}}, accessSingle},
		{"same MAC twice", []wireless.Client{owner, owner}, accessSingle},
		{"two claims plus unknown", []wireless.Client{missing, owner, {MAC: m3, IPv4: ip}}, accessMultiple},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, at)
			s.Clients.Status, s.Clients.ObservedAt, s.Conflicts.ObservedAt = evidence.StatusComplete, at, at
			s.Clients.Facts = tc.rows
			peer := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.2"}, at)
			peer.Clients.Status, peer.Clients.ObservedAt, peer.Conflicts.ObservedAt = evidence.StatusComplete, at, at
			peer.Clients.Facts = []wireless.Client{{MAC: m2, IPv4: ip}}
			groups := []conflict.Group{{Controller: s.Controller, IP: ip, Latest: at}, {Controller: peer.Controller, IP: ip, Latest: at}}
			var out bytes.Buffer
			a := app{env: Env{Stdout: &out}}
			got := a.conflictOverview(groups, wireless.NewIndex(s, peer))
			if got[conflictKey{s.Controller.Host, ip}] != tc.want || got[conflictKey{peer.Controller.Host, ip}] != accessSingle {
				t.Fatalf("got %v, want %s for first controller and one MAC for peer", got, tc.want)
			}
		})
	}
}

func TestAccessReviewAddressScope(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 12, 11, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("198.51.100.20")
	mapped := netip.MustParseAddr("::ffff:198.51.100.20")
	m1, _ := wireless.ParseMAC("0200-5e10-0001")
	m2, _ := wireless.ParseMAC("0200-5e10-0002")
	s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, at)
	s.Clients.Status, s.Clients.ObservedAt, s.Conflicts.ObservedAt = evidence.StatusComplete, at, at
	s.Clients.Facts = []wireless.Client{{MAC: m1, IPv4: mapped}, {MAC: m2, IPv4: ip}, {IPv4: ip.Next()}}
	groups := []conflict.Group{
		{Controller: s.Controller, IP: ip, Latest: at},
		{Controller: s.Controller, IP: ip.Next(), Latest: at},
		{Controller: s.Controller, IP: ip.Prev(), Latest: at},
	}
	check := func(want ...string) {
		t.Helper()
		got := addressOwners(wireless.NewIndex(s), groups)
		for i, label := range want {
			if v := got[conflictKey{s.Controller.Host, groups[i].IP}]; v != label {
				t.Errorf("address %s got %q want %q", groups[i].IP, v, label)
			}
		}
	}
	check(accessMultiple, accessUnknown, accessNone)
	s.Clients.Issues = []evidence.Issue{{}}
	check(accessMultiple, accessUnknown, accessUnknown)
	s.Clients.Issues = nil
	s.Station = &wireless.StationCoverage{MAC: m1, ObservedAt: at, Association: evidence.StatusComplete}
	check(accessUnknown, accessUnknown, accessUnknown)
	s.Station = nil
	s.Clients.Status = evidence.StatusPartial
	check(accessUnknown, accessUnknown, accessUnknown)
	s.Clients.Status = evidence.StatusComplete
	groups[0].Latest, groups[2].Latest = time.Time{}, at.Add(time.Second)
	check(accessUnknown, accessUnknown, accessUnknown)
}
