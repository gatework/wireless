package workflow_test

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
)

func TestStationScope_Resolve(t *testing.T) {
	t.Parallel()
	s := wireless.NewSnapshot(wireless.Controller{Host: "198.51.100.1"}, time.Time{})
	m := wireless.MAC{2, 0, 0, 0, 0, 1}
	s.Clients.Facts = []wireless.Client{{MAC: m}}
	s.Dot1X.Facts = []wireless.AuthSession{{MAC: m, Kind: wireless.AuthDot1X, Username: "alice"}}
	s.Clients.Status, s.Dot1X.Status = evidence.StatusComplete, evidence.StatusComplete
	s.Clients.ObservedAt, s.Dot1X.ObservedAt = t0, t0
	scope := workflow.StationScope{Index: wireless.NewIndex(s)}
	a, issues, err := scope.Resolve([]string{"alice", m.H3C()}, true)
	if err != nil || len(issues) > 0 || len(a) != 1 || len(a[0].Online) != 1 ||
		!slices.Contains(a[0].Evidence, wireless.EvidenceTyped) || !slices.Contains(a[0].Evidence, wireless.EvidenceSession) {
		t.Fatal(a, issues, err)
	}
	b, issues, err := scope.Resolve([]string{m.H3C(), "alice"}, true)
	if err != nil || len(issues) > 0 || !reflect.DeepEqual(a, b) {
		t.Fatal(b, issues, err)
	}
	s.Clients.Facts[0].Username = "bob"
	scope.Index = wireless.NewIndex(s)
	if got, issues, err := scope.Resolve([]string{"alice", m.H3C()}, true); err != nil || len(got) > 0 || len(issues) != 1 || !issues[0].Ambiguous {
		t.Fatal("conflicting identity should abort entire batch", got, issues, err)
	}
}

func TestStationScope_ExpansionLimit(t *testing.T) {
	t.Parallel()
	s := wireless.NewSnapshot(wireless.Controller{Host: "198.51.100.1"}, time.Time{})
	s.Clients.Status = evidence.StatusComplete
	for i := range workflow.MaxStations + 1 {
		m := wireless.MAC{2, 0, 0, 0, byte(i >> 8), byte(i)}
		s.Clients.Facts = append(s.Clients.Facts, wireless.Client{MAC: m, IPv4: netip.MustParseAddr("192.0.2.1")})
	}
	scope := workflow.StationScope{Index: wireless.NewIndex(s)}
	if got, _, err := scope.Resolve([]string{"192.0.2.0/24"}, true); !errors.Is(err, workflow.ErrTooManyStations) || len(got) != 0 {
		t.Fatal("oversized expansion", len(got), err)
	}
	s.Clients.Facts = s.Clients.Facts[:workflow.MaxStations]
	scope.Index = wireless.NewIndex(s)
	if got, issues, err := scope.Resolve([]string{"192.0.2.0/24", s.Clients.Facts[0].MAC.H3C()}, true); err != nil || len(issues) != 0 || len(got) != workflow.MaxStations {
		t.Fatal("valid deduplicated input", len(got), len(issues), err)
	}
}

func TestStationScopeRejectsMultipleControllers(t *testing.T) {
	t.Parallel()
	m := wireless.MAC{2, 0, 0, 0, 0, 1}
	ip := netip.MustParseAddr("192.0.2.1")
	a := wireless.NewSnapshot(wireless.Controller{Host: "198.51.100.1"}, time.Time{})
	b := wireless.NewSnapshot(wireless.Controller{Host: "198.51.100.2"}, time.Time{})
	a.Clients.Facts = []wireless.Client{{MAC: m, IPv4: ip, Username: "alice"}}
	b.Clients.Facts = slices.Clone(a.Clients.Facts)
	for _, sessionsOnly := range []bool{false, true} {
		if sessionsOnly {
			b.Clients.Facts = nil
			b.Dot1X.Facts = []wireless.AuthSession{{MAC: m, IPv4: ip, Username: "alice"}}
		}
		scope := workflow.StationScope{Index: wireless.NewIndex(a, b)}
		for _, input := range []string{"alice", ip.String(), "*0001"} {
			got, issues, err := scope.Resolve([]string{input}, true)
			if err != nil || len(got) != 0 || len(issues) != 1 || !issues[0].Ambiguous || len(issues[0].Candidates) != 1 {
				t.Fatalf("inferred %q across controllers: %v %v %v", input, got, issues, err)
			}
		}
		if got, issues, err := scope.Resolve([]string{m.H3C()}, false); err != nil || len(got) != 1 || len(issues) != 0 {
			t.Fatal("explicit MAC", got, issues, err)
		}
	}
	scope := workflow.StationScope{Index: wireless.NewIndex(a)}
	if got, issues, err := scope.Resolve([]string{"alice"}, false); err != nil || len(got) != 1 || len(issues) != 0 {
		t.Fatal("narrowed selection", got, issues, err)
	}
}

func TestStationScopeIncompleteEvidence(t *testing.T) {
	t.Parallel()
	d := device.Device{Mgmt: netip.MustParseAddr("192.0.2.1")}
	s := wireless.NewSnapshot(wireless.Controller{Host: d.Mgmt.String()}, time.Time{})
	m := wireless.MAC{2, 0, 0, 0, 0, 1}
	s.Clients.Facts = []wireless.Client{{MAC: m, Username: "alice"}}
	s.Clients.Status, s.Dot1X.Status, s.MAC.Status = evidence.StatusComplete, evidence.StatusComplete, evidence.StatusComplete
	for _, tc := range []struct {
		source                       cache.Source
		fail, partial, online, infer bool
	}{
		{cache.SourceStored, false, false, true, true},
		{cache.SourceFallback, false, false, false, false},
		{cache.SourceStored, true, false, false, false},
		{cache.SourceCollected, false, true, true, false},
	} {
		fr := cache.Freshness{Device: d, Receipt: &cache.Receipt{Source: tc.source}}
		if tc.fail {
			fr.Attempt = &cache.Receipt{Failure: failure.CodeIncomplete}
		}
		if tc.partial {
			s.Dot1X.Status = evidence.StatusPartial
		} else {
			s.Dot1X.Status = evidence.StatusComplete
		}
		fresh := workflow.Freshness{Controllers: []workflow.ControllerFreshness{{Host: s.Controller.Host, Freshness: fr}}}
		scope := workflow.SelectStations(nil, fresh, wireless.NewIndex(s), false)
		got, issues, err := scope.Resolve([]string{m.H3C()}, true)
		if err != nil || len(issues) != 0 || len(got) != 1 || (len(got[0].Online) > 0) != tc.online {
			t.Fatalf("typed MAC %+v: %v %v %v", tc, got, issues, err)
		}
		for _, q := range []string{"alice", "0200-0000"} {
			got, issues, err := scope.Resolve([]string{q}, true)
			if err != nil || (len(got) > 0) != tc.infer || (len(issues) > 0) == tc.infer {
				t.Fatalf("inferred %+v: %s %v %v %v", tc, q, got, issues, err)
			}
		}
	}
}

func TestStationScopeChecksOnlySelectedPlanObservations(t *testing.T) {
	t.Parallel()
	d := acs(1)[0]
	s := wireless.NewSnapshot(wireless.Controller{Host: d.Mgmt.String()}, t0)
	s.Clients.Status, s.Dot1X.Status, s.MAC.Status = evidence.StatusComplete, evidence.StatusComplete, evidence.StatusComplete
	s.Clients.Facts = []wireless.Client{{MAC: wireless.MAC{2, 0, 0, 0, 0, 1}, Username: "alice"}}
	for _, tc := range []struct {
		name     string
		identity cache.IdentityStatus
		dim      cache.DimensionReceipt
		reject   bool
	}{
		{"receipt", cache.IdentityMismatch, cache.DimensionReceipt{}, true},
		{"client table", "", cache.DimensionReceipt{Dimension: wireless.DimensionClients, Identity: cache.IdentityMismatch}, true},
		{"authentication command", "", cache.DimensionReceipt{Dimension: wireless.DimensionDot1X, Commands: []cache.CommandReceipt{{Identity: cache.IdentityMismatch}}}, true},
		{"MAC authentication", cache.IdentityMismatch, cache.DimensionReceipt{Dimension: wireless.DimensionMAC, Identity: cache.IdentityMismatch}, true},
		{"optional table", cache.IdentityMismatch, cache.DimensionReceipt{Dimension: wireless.DimensionAccessPoints, Identity: cache.IdentityMismatch}, false},
		{"matched", cache.IdentityMatched, cache.DimensionReceipt{Dimension: wireless.DimensionClients, Identity: cache.IdentityMatched}, false},
	} {
		fr := cache.Freshness{Device: d, Receipt: &cache.Receipt{Source: cache.SourceStored, Identity: tc.identity, Dimensions: []cache.DimensionReceipt{tc.dim}},
			Attempt: &cache.Receipt{Identity: cache.IdentityMismatch}}
		fresh := workflow.Freshness{Controllers: []workflow.ControllerFreshness{{Host: s.Controller.Host, Freshness: fr}}}
		scope := workflow.SelectStations(nil, fresh, wireless.NewIndex(s), true)
		got, issues, err := scope.Resolve([]string{"alice"}, false)
		if err != nil || tc.reject && (len(got) != 0 || len(issues) != 1 || !issues[0].IdentityMismatch || len(scope.Index.Snapshots()) != 0) ||
			!tc.reject && (len(got) != 1 || len(issues) != 0 || len(got[0].Online) != 1) {
			t.Errorf("%s: targets=%v issues=%v err=%v", tc.name, got, issues, err)
		}
	}
}
