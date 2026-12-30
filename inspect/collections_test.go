package inspect

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless/health"
)

func TestCollectionChoices(t *testing.T) {
	t.Parallel()
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	ap := environment.DimensionState{Dimension: aps, AttemptID: "a", CollectionID: "a", Status: evidence.StatusComplete, ObservedSource: cache.SourceCollected, ObservedAt: at}
	otherFailure := ap
	otherFailure.MemberFailure = failure.CodeTimeout
	failed := ap
	failed.Fallback, failed.AttemptID, failed.Status = true, "timeout", evidence.StatusFailed
	config := ap
	config.Dimension = configDim
	later := config
	later.AttemptID, later.CollectionID, later.ObservedAt = "b", "b", at.Add(time.Hour)
	station := ap
	station.Dimension, station.ObservedSource = clients, cache.SourceReused
	future := ap
	future.ObservedAt = time.Now().Add(time.Hour)
	for _, tc := range []struct {
		name, op      string
		states        []environment.DimensionState
		first, reason string
	}{
		{"timeout on other command", "ap.list", []environment.DimensionState{otherFailure}, "a", ""},
		{"other dimension irrelevant", "ap.get", []environment.DimensionState{ap, later}, "a", ""},
		{"two tables", "ap.check", []environment.DimensionState{config, ap}, "a", ""},
		{"split batch", "ap.check", []environment.DimensionState{ap, later}, "b", "multiple_collections"},
		{"duplicate cannot replace config", "ap.check", []environment.DimensionState{ap, ap}, "a", "incomplete_coverage"},
		{"recent failure", "ap.list", []environment.DimensionState{failed}, "a", "observation_incomplete"},
		{"future", "radio.list", []environment.DimensionState{future}, "a", "future_observation"},
		{"reused listing", "client.list", []environment.DimensionState{station}, "a", ""},
		{"reused diagnosis", "client.diagnose", []environment.DimensionState{station}, "a", "collected_required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := CollectionChoices([]Controller{{DeviceKey: "ac", Dimensions: tc.states}}, tc.op, "")
			if len(got) == 0 || got[0].CollectionID != tc.first || got[0].Recommended != (tc.reason == "") || tc.reason != "" && !slices.Contains(got[0].Reasons, tc.reason) {
				t.Fatal(got)
			}
			for _, c := range got {
				if c.CollectionID == "timeout" || c.Recommended && len(got) > 1 {
					t.Fatal(c)
				}
			}
		})
	}
}

func TestResolveCollectionCoverage(t *testing.T) {
	t.Parallel()
	r := stationSamples(t, 0, tunnelSample(t, "Master"), stationSample{clients: stationTable()})
	q := Query{Operation: "ap.list", Limit: 1}
	page, err := r.ResolveCollection(t.Context(), q)
	if err != nil || len(page.Rows) != 1 || page.Rows[0].Recommended || page.Rows[0].Devices != 1 || page.Scope.Devices != 2 || !slices.Equal(page.Rows[0].Missing, []evidence.Dimension{aps}) {
		t.Fatal(page, err)
	}
	r.Authorize = func(d device.Device) bool { return d.ID == "ac0" }
	page, err = r.ResolveCollection(t.Context(), q)
	if err != nil || len(page.Rows) != 1 || !page.Rows[0].Recommended || page.Scope.Devices != 1 || len(page.Gaps) != 0 {
		t.Fatal(page, err)
	}
	q.Operation = "service.check"
	page, err = r.ResolveCollection(t.Context(), q)
	if err != nil || len(page.Rows) != 1 || page.Rows[0].Recommended || len(page.Rows[0].Missing) != 2 {
		t.Fatal(page, err)
	}
}

func TestResolvePeerCoverage(t *testing.T) {
	t.Parallel()
	r := stationSamples(t, 0, tunnelSample(t, "Master"), stationSample{clients: stationTable()})
	q := Query{Operation: "ap.peers", DeviceKey: cache.DeviceKey(r.Devices[0], "")}
	p, err := r.ResolveCollection(t.Context(), q)
	if err != nil || p.Scope.DeviceKey != q.DeviceKey || p.Scope.Devices != 2 || len(p.Rows) != 1 ||
		p.Rows[0].Recommended || !slices.Contains(p.Gaps, "incomplete_coverage") {
		t.Fatalf("anchored peer check lost visible controllers: %+v %v", p, err)
	}
	q.Operation = "ap.get"
	p, err = r.ResolveCollection(t.Context(), q)
	if err != nil || p.Scope.Devices != 1 || len(p.Rows) != 1 || !p.Rows[0].Recommended {
		t.Fatalf("single-controller read changed: %+v %v", p, err)
	}
	q.Operation = "ap.peers"
	r.Authorize = func(d device.Device) bool { return d.ID == "ac0" }
	p, err = r.ResolveCollection(t.Context(), q)
	if err != nil || p.Scope.Devices != 1 || len(p.Rows) != 1 || !p.Rows[0].Recommended {
		t.Fatalf("invisible peer influenced coverage: %+v %v", p, err)
	}
	q.DeviceKey = cache.DeviceKey(r.Devices[1], "")
	p, err = r.ResolveCollection(t.Context(), q)
	if !errors.Is(err, environment.ErrReplayUnavailable) || len(p.Rows) != 0 || p.Scope.Devices != 0 {
		t.Fatalf("invisible anchor disclosed a batch: %+v %v", p, err)
	}
}

func TestResolveDuplicateMACCoverage(t *testing.T) {
	t.Parallel()
	const window = 30 * time.Minute
	for _, tc := range []struct {
		name              string
		skew              time.Duration
		reuse, restricted bool
		gap               string
	}{
		{name: "aligned", skew: window / 2},
		{name: "skewed", skew: window/2 + time.Second, gap: "observation_time_mismatch"},
		{name: "reused", reuse: true, gap: "collected_required"},
		{name: "restricted", restricted: true, gap: "fleet_scope_required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			one := stationSample{clients: stationTable()}
			last := one
			last.reusedClients = tc.reuse
			r := stationSamples(t, tc.skew, one, one, last)
			if tc.restricted {
				r.Authorize = func(d device.Device) bool { return d.ID != "ac2" }
			}
			for _, op := range []string{"risk.list", "risk.summary"} {
				q := Query{Operation: op, Rule: string(health.RuleDuplicateMAC)}
				p, err := r.ResolveCollection(t.Context(), q)
				if err != nil || !slices.Equal(p.Scope.RequiredDimensions, []evidence.Dimension{clients}) ||
					len(p.Rows) != 1 || p.Rows[0].Recommended != (tc.gap == "") ||
					tc.gap != "" && !slices.Contains(p.Rows[0].Reasons, tc.gap) {
					t.Fatalf("%s: %+v %v", op, p, err)
				}
				q.DeviceKey = cache.DeviceKey(r.Devices[0], "")
				p, err = r.ResolveCollection(t.Context(), q)
				if err != nil || len(p.Rows) != 1 || p.Rows[0].Recommended || !slices.Contains(p.Gaps, "fleet_scope_required") {
					t.Fatalf("cannot use a single controller: %+v %v", p, err)
				}
			}
		})
	}
}

func TestTargetedAPEvidence(t *testing.T) {
	t.Parallel()
	a, b := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	r := stationSamples(t, 0, a, b)
	q := Query{CollectionID: "stations", Limit: 1, InventoryOnly: true, APID: 5}
	p, err := r.AccessPoints(t.Context(), q)
	if err != nil || p.Total != 2 || p.NextOffset != 1 || p.Unique == nil || *p.Unique || len(p.Rows) != 1 {
		t.Fatal(p, err)
	}
	q.APID, q.APIP = 3, "::ffff:198.51.100.21"
	p, err = r.AccessPoints(t.Context(), q)
	if err != nil || p.Total != 1 || p.Unique == nil || !*p.Unique || p.Rows[0].Clients != nil || len(p.Observations) != 2 {
		t.Fatal(p, err)
	}
	q.APID = 5
	p, err = r.AccessPoints(t.Context(), q)
	if err != nil || p.Total != 0 || p.Unique == nil || *p.Unique {
		t.Fatal(p, err)
	}
	a.clients = strings.Replace(a.clients, "clients: 2", "clients: 3", 1)
	r = stationSamples(t, 0, a)
	q.APID, q.InventoryOnly = 3, false
	p, err = r.AccessPoints(t.Context(), q)
	if err != nil || p.Total != 1 || p.Rows[0].Clients != nil || p.Rows[0].State != "Run" || !*p.Unique || len(p.EvidenceIssues) == 0 {
		t.Fatal(p, err)
	}
	issue := p.EvidenceIssues[0]
	if issue.Dimension != clients || !slices.Equal(issue.AffectedFields, []string{"clients"}) || !issue.Retryable || issue.Effect != "unknown" {
		t.Fatal(issue)
	}
}

func BenchmarkAPLookup(b *testing.B) {
	data, err := os.ReadFile("../vendors/h3c/testdata/aps.txt")
	if err != nil {
		b.Fatal(err)
	}
	clientsData, err := os.ReadFile("../vendors/h3c/testdata/clients.txt")
	if err != nil {
		b.Fatal(err)
	}
	r := stationSamples(b, 0, stationSample{aps: string(data), clients: string(clientsData)})
	for _, tc := range []struct {
		name      string
		inventory bool
	}{{"with_clients", false}, {"inventory_only", true}} {
		b.Run(tc.name, func(b *testing.B) {
			q := Query{CollectionID: "stations", APID: 3, InventoryOnly: tc.inventory}
			var size int
			for b.Loop() {
				page, err := r.AccessPoints(b.Context(), q)
				if err != nil || page.Total != 1 {
					b.Fatal(page, err)
				}
				raw, err := json.Marshal(page)
				if err != nil {
					b.Fatal(err)
				}
				size = len(raw)
			}
			b.ReportMetric(float64(size), "bytes/result")
		})
	}
}
