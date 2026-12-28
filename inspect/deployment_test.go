package inspect

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

func deploymentSweep() *sweep {
	cfg := wireless.Configuration{
		APs:    map[string]wireless.APConfig{"a": {Name: "a", Model: "m1"}, "c": {Name: "c"}},
		Groups: map[string]wireless.APGroup{"group1": {APs: []string{"a", "b"}}},
	}
	s := &sweep{key: "ac", snapshot: &wireless.Snapshot{}, refs: make(map[evidence.Dimension]ObservationRef)}
	s.snapshot.Configuration.Facts = []wireless.Configuration{cfg}
	s.snapshot.AccessPoints.Facts = []wireless.AccessPoint{
		{Name: "d", State: wireless.APIdle},
		{Name: "b", Group: "group1", State: wireless.APIdle},
		{Name: "a", Group: "group2", Model: "m2", State: wireless.APRun},
	}
	for _, dim := range []evidence.Dimension{aps, configDim} {
		s.refs[dim] = ObservationRef{ID: string(dim), Status: evidence.StatusComplete, ObservedAt: time.Unix(12345, 0)}
	}
	return s
}

func TestDeploymentUnion(t *testing.T) {
	t.Parallel()
	s := deploymentSweep()
	var all []APDeployment
	for offset := range 4 {
		p := Page[APDeployment]{Offset: offset, Limit: 1}
		if err := s.deployments(t.Context(), &p, ""); err != nil || p.Total != 4 || len(p.Rows) != 1 || len(p.Gaps) != 0 || (offset < 3) != (p.NextOffset == offset+1) {
			t.Fatal(p, err)
		}
		all = append(all, p.Rows[0])
	}
	for i, name := range []string{"a", "b", "c", "d"} {
		row := all[i]
		if row.Object.APKey != APKey(s.key, name) || len(row.EvidenceRefs) != 2 || *row.Configured != (name != "d") || *row.Observed != (name != "c") {
			t.Fatal(row)
		}
	}
	if all[0].Presence != "both" || all[0].Checks[0].Verdict != "mismatch" || all[0].Checks[1].Verdict != "mismatch" || all[0].ConfiguredGroupKey == all[0].ObservedGroupKey {
		t.Fatal(all[0])
	}
	if all[1].Presence != "both" || all[1].Checks[1].Verdict != "not_applicable" || all[1].CAPWAP != "Idle" {
		t.Fatal(all[1])
	}
	if all[2].Presence != "configuration_only" || all[2].CAPWAP != "" || all[3].Presence != "runtime_only" || all[3].CAPWAP != "Idle" {
		t.Fatal(all[2:])
	}
}

func TestDeploymentGaps(t *testing.T) {
	t.Parallel()
	for _, dim := range []evidence.Dimension{aps, configDim} {
		s := deploymentSweep()
		delete(s.refs, dim)
		p := Page[APDeployment]{Limit: 1}
		if err := s.deployments(t.Context(), &p, APKey("ac", "a")); err != nil || len(p.Rows) != 1 || len(p.Gaps) == 0 {
			t.Fatal(p, err)
		}
		row := p.Rows[0]
		if row.Presence != "unknown" || (row.Observed == nil) != (dim == aps) || (row.Configured == nil) != (dim == configDim) || len(row.EvidenceRefs) != 1 || row.Checks[0].Verdict != "unknown" {
			t.Fatal(row)
		}
	}
	s := deploymentSweep()
	s.config().Groups["conflicting"] = wireless.APGroup{APs: []string{"b"}}
	p := Page[APDeployment]{Limit: 1}
	if err := s.deployments(t.Context(), &p, ""); err != nil || !slices.Contains(p.Gaps, "ambiguous_ap_group") {
		t.Fatal(p, err)
	}
	p = Page[APDeployment]{Limit: 1}
	if err := s.deployments(t.Context(), &p, APKey("ac", "a")); err != nil || len(p.Gaps) > 0 || p.Total != 1 {
		t.Fatal(p, err)
	}
	p = Page[APDeployment]{Limit: 1}
	if err := s.deployments(t.Context(), &p, APKey("other", "a")); err != nil || !slices.Contains(p.Gaps, "ap_not_found") || p.Total != 0 {
		t.Fatal(p, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.deployments(ctx, &p, ""); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestDeploymentRejectsUnusedScope(t *testing.T) {
	t.Parallel()
	for _, q := range []Query{
		{CollectionID: "x"}, {DeviceKey: "ac"},
		{CollectionID: "x", DeviceKey: "ac", RadioID: 1},
		{CollectionID: "x", DeviceKey: "ac", Target: "192.0.2.1"},
	} {
		if _, err := new(Reader).CheckAPs(t.Context(), q); !errors.Is(err, ErrQuery) {
			t.Fatal(q, err)
		}
	}
}

func BenchmarkDeploymentPage(b *testing.B) {
	s := deploymentSweep()
	cfg := s.config()
	for i := range 10000 {
		name := "ap" + strconv.Itoa(i)
		cfg.APs[name] = wireless.APConfig{Name: name, Model: "m1"}
		s.snapshot.AccessPoints.Facts = append(s.snapshot.AccessPoints.Facts, wireless.AccessPoint{Name: name, Model: "m1", State: wireless.APRun})
	}
	for b.Loop() {
		p := Page[APDeployment]{Limit: 50}
		if err := s.deployments(b.Context(), &p, ""); err != nil || p.Total != 10004 || len(p.Rows) != 50 {
			b.Fatal(p.Total, err)
		}
	}
}
