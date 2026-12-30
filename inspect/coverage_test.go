package inspect

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func TestCoverageClock(t *testing.T) {
	t.Parallel()
	now := stationTime()
	policy := cache.Policy{DefaultTTL: time.Hour, TTL: map[evidence.Dimension]time.Duration{aps: time.Minute}}
	state := environment.DimensionState{Dimension: aps, CollectionID: "previous", AttemptID: "latest", AttemptAt: now, ObservedAt: now.Add(-time.Minute), Fallback: true}
	cell := dimensionCoverage(now, policy, aps, &state)
	if cell.State != "fresh" || !cell.Record.Fallback || cell.TTLSeconds != 60 || !cell.ExpiresAt.Equal(now) {
		t.Fatal(cell)
	}
	for _, tc := range []struct {
		at   time.Time
		want string
	}{
		{now.Add(-time.Minute - time.Nanosecond), "stale_evidence"},
		{now.Add(time.Nanosecond), "future_evidence"},
		{time.Time{}, "missing_freshness"},
	} {
		state.ObservedAt = tc.at
		got := dimensionCoverage(now, policy, aps, &state)
		if got.State != tc.want || got.Record.AttemptID != "latest" || got.Record.CollectionID != "previous" {
			t.Fatal(got)
		}
	}
	state.CollectionID = ""
	if dimensionCoverage(now, policy, aps, &state).State != "failed" || dimensionCoverage(now, policy, aps, nil).State != "missing" {
		t.Fatal("failed and never collected must differ")
	}
}

func TestCoverageScopeAndMissingDimensions(t *testing.T) {
	t.Parallel()
	a, b := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	a.reused = true
	r := stationSamples(t, 0, a, b)
	r.Freshness = cache.Policy{DefaultTTL: time.Hour}
	p, err := r.Coverage(t.Context(), Query{Limit: 1})
	if err != nil || p.Total != 2 || p.NextOffset != 1 || len(p.Rows) != 1 || p.Scope.Devices != 2 {
		t.Fatal(p, err)
	}
	second, err := r.Coverage(t.Context(), Query{Limit: 1, Offset: 1})
	if err != nil || second.Total != 2 || len(second.Rows) != 1 || second.Rows[0].DeviceKey == p.Rows[0].DeviceKey {
		t.Fatal(second, err)
	}
	r.Authorize = func(d device.Device) bool { return d.ID == "ac0" }
	p, err = r.Coverage(t.Context(), Query{})
	if err != nil || p.Total != 1 || p.Scope.Devices != 1 || len(p.Rows) != 1 || len(p.Rows[0].Dimensions) != len(wireless.Dimensions()) || !slices.Contains(p.Gaps, "stale_evidence") {
		t.Fatal(p, err)
	}
	for i, d := range p.Rows[0].Dimensions {
		if d.Dimension != wireless.Dimensions()[i] {
			t.Fatal("unstable order", d)
		}
		switch d.Dimension {
		case clients, aps:
			if d.Record == nil || !d.Record.ObservedAt.Equal(stationTime()) || d.State != "stale_evidence" {
				t.Fatal(d)
			}
			if d.Dimension == aps && d.Record.ObservedSource != cache.SourceReused {
				t.Fatal("lost reuse flag", d)
			}
		default:
			if d.State != "missing" || d.Record != nil {
				t.Fatal(d)
			}
		}
	}
	hidden := cache.DeviceKey(r.Devices[1], "")
	if _, err := r.Coverage(t.Context(), Query{DeviceKey: hidden}); !errors.Is(err, environment.ErrReplayUnavailable) {
		t.Fatal("hidden device", err)
	}
	for name, q := range map[string]Query{"coverage": {CollectionID: "any"}, "redundancy": {DeviceKey: hidden}} {
		if !errors.Is(ValidateQuery(name, q), ErrQuery) {
			t.Fatal("silently accepted incompatible filter", name)
		}
	}
}

func TestFocusedPatrolKeepsEvidenceSeparate(t *testing.T) {
	t.Parallel()
	at, root := stationTime(), t.TempDir()
	a, b := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	r := publishStations(t, root, "paired", at, 0, a, b)
	r.Freshness = cache.Policy{DefaultTTL: time.Hour}
	inspector, err := health.New(assess.Policy{}, nil, health.Options{Quality: r.Models.Quality, Roaming: r.Models.Roaming})
	if err != nil {
		t.Fatal(err)
	}
	r.Inspector = inspector
	q := patrol.Query{Now: at.Add(time.Minute), Focus: "redundancy"}
	full, err := r.Patrol(t.Context(), q)
	if err != nil || len(full.Breakdown) != 6 || full.Breakdown[0].Value != 1 || full.After != "paired" {
		t.Fatal(full, err)
	}
	publishStations(t, root, "partial", at.Add(time.Minute), 0, a)
	limited, err := r.Patrol(t.Context(), q)
	if err != nil || limited.After != "partial" || len(limited.Breakdown) > 0 || limited.ObservationCoverage.Reference == nil || limited.NextAction.Operation != "wireless.redundancy" || limited.NextAction.Arguments["collection_id"] != "paired" {
		t.Fatal(limited, err)
	}
	q.After = "partial"
	fixed, err := r.Patrol(t.Context(), q)
	if err != nil || fixed.ObservationCoverage.Reference != nil || fixed.ObservationCoverage.Latest != nil || fixed.NextAction.Arguments["collection_id"] != "partial" {
		t.Fatal(fixed, err)
	}
	q.Focus, q.After = "ap", ""
	focused, err := r.Patrol(t.Context(), q)
	if err != nil || focused.ObservationCoverage.Reference == nil || len(focused.Breakdown) == 0 || len(focused.Items) != len(limited.Items) {
		t.Fatal(focused, err)
	}
	for _, g := range focused.ObservationCoverage.Reference.Checks {
		if g.Rule != string(health.RuleAPNotRunning) {
			t.Fatal(g)
		}
	}
}
