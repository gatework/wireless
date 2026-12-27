package conflict_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/conflict"
)

func mac(s string) wireless.MAC {
	m, err := wireless.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func TestAnalyze(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 11, 13, 8, 0, 0, 0, time.UTC)
	s := wireless.NewSnapshot(wireless.Controller{Host: "h"}, t0)
	var clients []wireless.Client
	for i := range 50 {
		clients = append(clients, wireless.Client{MAC: mac(fmt.Sprintf("0200-5e00-%04x", i)), IPv4: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})})
	}
	s.Clients, _ = evidence.NewObservation(wireless.DimensionClients, evidence.StatusComplete, time.Time{}, clients, nil, nil)
	rogue := netip.MustParseAddr("198.51.100.80")
	pair := netip.MustParseAddr("192.0.2.200")
	once := netip.MustParseAddr("192.0.2.201")
	var facts []wireless.IPConflict
	for i := range 4 {
		facts = append(facts, wireless.IPConflict{IP: rogue, NewMAC: mac(fmt.Sprintf("0000-5e00-53%02x", i)), OldMAC: mac("0000-5e00-53ff"), At: t0})
		facts = append(facts, wireless.IPConflict{IP: pair, NewMAC: mac("0200-5e00-0001"), OldMAC: mac("0200-5e00-0002"), At: t0})
	}
	facts = append(facts, wireless.IPConflict{IP: once, NewMAC: mac("0200-5e00-0003"), OldMAC: mac("0200-5e00-0004"), At: t0})
	s.Conflicts, _ = evidence.NewObservation(wireless.DimensionConflicts, evidence.StatusComplete, time.Time{}, facts, nil, nil)
	got := conflict.Analyze(s, time.Time{})
	want := map[netip.Addr]conflict.Pattern{rogue: conflict.PatternShared, pair: conflict.PatternPair, once: conflict.PatternSporadic}
	if len(got) != 3 {
		t.Fatalf("groups = %+v", got)
	}
	for _, g := range got {
		if g.Pattern != want[g.IP] {
			t.Errorf("%s: %s, want %s", g.IP, g.Pattern, want[g.IP])
		}
	}
	r := got[0]
	if r.IP != rogue || !r.Foreign || len(r.Batches) != 1 || r.Batches[0].OUI != "0000-5e" || r.Batches[0].Count != 5 {
		t.Errorf("rogue group = %+v", r)
	}
	if got[1].Foreign {
		t.Errorf("in-plan address flagged foreign: %+v", got[1])
	}
}

func TestAnalyzeRequiresDistinctPeersAndCompleteCoverage(t *testing.T) {
	t.Parallel()
	a, b := mac("0200-5e00-0001"), mac("0200-5e00-0002")
	ip := netip.MustParseAddr("198.51.100.20")
	s := wireless.NewSnapshot(wireless.Controller{}, time.Time{})
	s.Clients.Status = evidence.StatusPartial
	s.Clients.Facts = []wireless.Client{{MAC: a, IPv4: netip.MustParseAddr("192.0.2.2")}}
	for range 4 {
		s.Conflicts.Facts = append(s.Conflicts.Facts, wireless.IPConflict{IP: ip, NewMAC: a, OldMAC: a})
	}
	s.Conflicts.Facts = append(s.Conflicts.Facts, wireless.IPConflict{IP: ip, NewMAC: b, OldMAC: a})
	got := conflict.Analyze(s, time.Time{})
	if len(got) != 1 || got[0].Pattern != conflict.PatternSporadic || got[0].Foreign || len(got[0].MACs) != 2 || got[0].Count != 5 {
		t.Fatalf("unsupported inference from identical claimants or a partial listing: %+v", got)
	}
	s.Conflicts.Facts = append(s.Conflicts.Facts, wireless.IPConflict{IP: ip, NewMAC: a, OldMAC: b}, wireless.IPConflict{IP: ip, NewMAC: b, OldMAC: a})
	if g := conflict.Analyze(s, time.Time{})[0]; g.Pattern != conflict.PatternPair || g.Foreign {
		t.Fatalf("bidirectional pair: %+v", g)
	}
}

func TestForeignRequiresReliableReferencePopulation(t *testing.T) {
	t.Parallel()
	a, b := mac("0200-5e00-0001"), mac("0200-5e00-0002")
	normal := wireless.Client{MAC: a, IPv4: netip.MustParseAddr("192.0.2.12")}
	for _, tc := range []struct {
		name    string
		other   wireless.Client
		foreign bool
	}{
		{"invalid address", wireless.Client{MAC: b, IPv4State: wireless.AddressInvalid}, false},
		{"unknown address", wireless.Client{MAC: b, IPv4State: wireless.AddressUnknown}, false},
		{"multicast", wireless.Client{MAC: b, IPv4: netip.MustParseAddr("224.0.0.1")}, false},
		{"duplicate station", normal, false},
		{"confirmed unassigned", wireless.Client{MAC: b, IPv4State: wireless.AddressAbsent}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := wireless.NewSnapshot(wireless.Controller{}, time.Time{})
			s.Clients.Status = evidence.StatusComplete
			s.Clients.Facts = []wireless.Client{normal, tc.other}
			s.Conflicts.Facts = []wireless.IPConflict{{IP: netip.MustParseAddr("198.51.100.55"), OldMAC: a, NewMAC: b}}
			groups := conflict.Analyze(s, time.Time{})
			if len(groups) != 1 || groups[0].Foreign != tc.foreign {
				t.Errorf("foreign=%t expected, got %+v", tc.foreign, groups)
			}
		})
	}
}
