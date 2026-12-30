package inspect

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/wireless/health"
)

func TestPatrolCoverageAndReference(t *testing.T) {
	t.Parallel()
	root, now := t.TempDir(), stationTime()
	a, b := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	r := publishStations(t, root, "stations", now, 0, a, b)
	publishStations(t, root, "partial", now.Add(time.Minute), 0, a)
	pinned := patrolStations(t, r, "")
	if pinned.ObservationCoverage == nil || pinned.ObservationCoverage.Latest != nil || pinned.ObservationCoverage.Reference != nil {
		t.Fatalf("pinned read discovered another batch: %+v", pinned.ObservationCoverage)
	}
	query := patrol.Query{Now: now.Add(2 * time.Minute), Assistant: true}
	report, err := r.Patrol(t.Context(), query)
	if err != nil || report.After != "partial" || report.Before != "" || report.Comparable || !slices.Contains(report.Gaps, "partial_inventory") {
		t.Fatalf("replaced current assessment: %+v %v", report, err)
	}
	c := report.ObservationCoverage
	if c == nil || c.Selected != 2 || c.Members != 1 || c.Latest == nil || c.Latest.ID != "partial" || c.Latest.Members != 1 || c.Reference == nil {
		t.Fatalf("bad coverage: %+v", c)
	}
	h := c.Reference
	if h.ID != "stations" || h.Members != 2 || h.Observations <= h.Objects || !h.First.Equal(now) || !h.Last.Equal(now) || len(h.Checks) == 0 {
		t.Fatalf("bad historical sample: %+v", h)
	}
	for _, g := range h.Checks {
		act := g.NextAction
		if g.Confirmation != ConfirmationNeedsVerification || act == nil || act.Operation != "wireless.risk.list" ||
			act.Arguments["collection_id"] != h.ID || act.Arguments["rule"] != g.Rule || act.Arguments["device_key"] != "" {
			t.Fatal(g, act)
		}
	}
	for _, item := range report.Items {
		if item.Change != "incomparable" || item.Rule == string(health.RuleDuplicateMAC) || item.NextAction != nil && item.NextAction.Arguments["collection_id"] != "partial" {
			t.Fatal(item)
		}
	}
	query.Filtered = true
	reduced, err := r.Patrol(t.Context(), query)
	if err != nil || reduced.ObservationCoverage.Reference != nil || len(reduced.Items) != len(report.Items) {
		t.Fatal(reduced.ObservationCoverage, err)
	}
}

func TestPatrolRejectsUnverifiedReference(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name               string
		skew               time.Duration
		reused, restricted bool
	}{
		{name: "clock", skew: 31 * time.Minute},
		{name: "reused", reused: true},
		{name: "restricted", restricted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
			b.reused = tc.reused
			r := stationSamples(t, tc.skew, a, b)
			patrolStations(t, r, "")
			if tc.restricted {
				r.Authorize = func(d device.Device) bool { return d.ID == "ac0" }
			}
			p, err := r.Patrol(t.Context(), patrol.Query{Now: stationTime().Add(time.Hour)})
			if err != nil || p.ObservationCoverage == nil {
				t.Fatal(err)
			}
			c := p.ObservationCoverage
			if tc.restricted {
				if c.Selected != 1 || c.Members != 1 || c.Latest.Members != 1 || c.Reference == nil || c.Reference.Members != 1 || c.Reference.Observations != c.Reference.Objects {
					t.Fatal(c)
				}
			} else if c.Reference != nil {
				t.Fatalf("invalid reference %+v", c.Reference)
			}
		})
	}
}

func TestPatrolBeforeFirstCollection(t *testing.T) {
	t.Parallel()
	r := stationSamples(t, 0, tunnelSample(t, "Master"), tunnelSample(t, "Backup"))
	r.Path = filepath.Join(t.TempDir(), "absent.sqlite")
	r.Authorize = func(d device.Device) bool { return d.ID == "ac0" }
	p, err := r.Patrol(t.Context(), patrol.Query{Now: stationTime()})
	if err != nil || p.ObservationCoverage == nil || p.ObservationCoverage.Selected != 1 || p.ObservationCoverage.Members != 0 || p.Checked != 0 ||
		p.Comparable || p.NextAction == nil || p.NextAction.Operation != "wireless.controller.list" || !slices.Contains(p.Gaps, "observation_unavailable") {
		t.Fatal(p, err)
	}
	if _, err := os.Stat(r.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created a database on read", err)
	}
	p, err = r.Patrol(t.Context(), patrol.Query{Before: "a", After: "b", Now: stationTime()})
	if !errors.Is(err, os.ErrNotExist) || p.NextAction != nil {
		t.Fatal("pinned replay fell back to inventory", p, err)
	}
}
