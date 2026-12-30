package wireless_test

import (
	"testing"
	"time"

	"github.com/gatework/wireless"
)

func TestIndex_Resolve(t *testing.T) {
	t.Parallel()
	ix := fleet()
	tests := []struct {
		query      string
		actionable []string
		excluded   int
	}{
		{"192.0.2.10", nil, 2}, // dual AC association plus one historical hint
		{"192.0.2.11", []string{"0200-5e10-0002"}, 0},
		{"alice", nil, 1},
		{"ali", nil, 0}, // substrings never resolve for actions
		{"bob", []string{"0200-5e10-0099"}, 0},
		{"0200-5e10-00aa", []string{"0200-5e10-00aa"}, 0}, // not seen, still blockable
		{"10-000*", nil, 0},
		{"*10-0001", nil, 1},
		{"*10-0002", []string{"0200-5e10-0002"}, 0},
	}
	for _, tc := range tests {
		q, _ := wireless.ParseQuery(tc.query)
		all := ix.Resolve(q)
		act := wireless.Actionable(all)
		var got []string
		for _, a := range act {
			got = append(got, a.MAC.H3C())
		}
		if len(got) != len(tc.actionable) || len(all)-len(act) != tc.excluded {
			t.Errorf("Resolve(%q) = %v (+%d excluded), want %v (+%d)", tc.query, got, len(all)-len(act), tc.actionable, tc.excluded)
			continue
		}
		for i := range got {
			if got[i] != tc.actionable[i] {
				t.Errorf("Resolve(%q)[%d] = %s, want %s", tc.query, i, got[i], tc.actionable[i])
			}
		}
	}
	q, _ := wireless.ParseQuery("0200-5e10-0001")
	if r := ix.Resolve(q); len(r[0].Online) != 2 {
		t.Errorf("online controllers = %v", r[0].Online)
	}
}

func TestInferredStationNeedsOneConsistentAssociation(t *testing.T) {
	t.Parallel()
	m := mac("0200-5e10-0001")
	client := wireless.Client{MAC: m, APName: "one", AKM: "802.1x", Username: "alice"}
	auth := wireless.AuthSession{MAC: m, Kind: wireless.AuthDot1X, Username: "alice"}
	for _, tc := range []struct {
		name string
		edit func(*wireless.Snapshot)
	}{
		{"handoff", func(s *wireless.Snapshot) {
			other := client
			other.APName = "two"
			s.Clients.Facts = append(s.Clients.Facts, other)
		}},
		{"repeated session", func(s *wireless.Snapshot) { s.Dot1X.Facts = append(s.Dot1X.Facts, auth) }},
		{"unknown time", func(s *wireless.Snapshot) { s.Dot1X.ObservedAt = time.Time{} }},
		{"stale", func(s *wireless.Snapshot) { s.Dot1X.ObservedAt = s.Clients.ObservedAt.Add(-time.Hour) }},
		{"other authenticator", func(s *wireless.Snapshot) { s.Dot1X.Facts[0].Kind = wireless.AuthMAC }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := wireless.NewSnapshot(wireless.Controller{Host: "198.51.100.1"}, time.Time{})
			s.Clients = observation(wireless.DimensionClients, client)
			s.Dot1X = observation(wireless.DimensionDot1X, auth)
			tc.edit(s)
			ix := wireless.NewIndex(s)
			q, _ := wireless.ParseQuery("alice")
			if got := ix.Resolve(q); len(got) != 1 || !got[0].Ambiguous || len(wireless.Actionable(got)) != 0 {
				t.Fatalf("ambiguous station resolved: %+v", got)
			}
			q, _ = wireless.ParseQuery(m.String())
			if got := wireless.Actionable(ix.Resolve(q)); len(got) != 1 || got[0].MAC != m {
				t.Fatalf("explicit station lost: %+v", got)
			}
		})
	}
}

func TestResolveRequiresOneSourceAndAlignedSession(t *testing.T) {
	t.Parallel()
	m := mac("0200-5e10-0001")
	client := wireless.Client{MAC: m, UserAuth: "802.1x"}
	auth := wireless.AuthSession{MAC: m, Kind: wireless.AuthDot1X, Username: "alice"}
	query, _ := wireless.ParseQuery("alice")
	for _, tc := range []struct {
		name        string
		split       bool
		sessionOnly bool
		skew        time.Duration
		ambiguous   bool
	}{
		{name: "row on boundary", skew: 30 * time.Minute},
		{name: "stale row", skew: 30*time.Minute + time.Nanosecond, ambiguous: true},
		{name: "stale orphan", sessionOnly: true, skew: -time.Hour, ambiguous: true},
		{name: "session without association", sessionOnly: true},
		{name: "separate views at same address", split: true, ambiguous: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ac := wireless.Controller{Host: "192.0.2.1", Name: "first"}
			s := wireless.NewSnapshot(ac, time.Time{})
			s.Clients = observation(wireless.DimensionClients, client)
			if tc.sessionOnly {
				s.Clients.Facts = nil
			}
			snaps := []*wireless.Snapshot{s}
			if tc.split {
				ac.Name = "second"
				s = wireless.NewSnapshot(ac, time.Time{})
				s.Clients = observation[wireless.Client](wireless.DimensionClients)
				snaps = append(snaps, s)
			}
			s.Dot1X = observation(wireless.DimensionDot1X, auth)
			s.Dot1X.Facts[0].ObservedAt = s.Dot1X.ObservedAt.Add(tc.skew)
			ix := wireless.NewIndex(snaps...)
			got := ix.Resolve(query)
			if len(got) != 1 || got[0].Ambiguous != tc.ambiguous {
				t.Fatalf("resolved targets = %+v", got)
			}
			if tc.ambiguous && (len(got[0].Sources) != len(snaps) || len(wireless.Actionable(got)) != 0) {
				t.Fatalf("competing or unverified sources = %+v", got)
			}
			if tc.sessionOnly && (len(ix.Controllers(m)) != 0 || len(got[0].Online) != 0) {
				t.Fatal("authentication by itself cannot establish an association")
			}
		})
	}
}
