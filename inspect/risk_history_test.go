package inspect

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestAssessmentMetadataIsScopedAndWitnessed(t *testing.T) {
	t.Parallel()
	r := stationSamples(t, time.Minute, tunnelSample(t, "Master"), tunnelSample(t, "Backup"))
	var rows []assess.Observation
	start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	policies := []string{string(evidence.DigestString("first")), string(evidence.DigestString("second"))}
	for i, d := range r.Devices {
		key := cache.DeviceKey(d, "")
		row := assess.Observation{DeviceKey: key, Rule: string(health.RuleRadioBusy), Subject: "ap:private/radio:1",
			Policy: policies[i], Status: "fail", Severity: "medium", ObservationID: environment.ObservationID("stations", key, 1),
			ObservedAt: start.Add(time.Duration(i+1) * time.Minute)}
		rows = append(rows, row)
		if i == 0 {
			row.Subject, row.Policy = "ap:private/radio:2", "private-policy"
			rows = append(rows, row)
			row.Subject, row.Policy, row.ObservedAt = "ap:private/radio:3", policies[0], start.Add(9*time.Hour)
			rows = append(rows, row)
			row.Subject, row.Status, row.ObservationID, row.ObservedAt = "controller", "skipped", "", time.Time{}
			rows = append(rows, row)
		}
	}
	if err := environment.PublishOutcomes(t.Context(), filepath.Dir(r.Path), "lab", "stations", rows); err != nil {
		t.Fatal(err)
	}
	check := func(devices, outcomes, linked int, first, last time.Time, want []string) {
		t.Helper()
		p, err := r.Assessments(t.Context(), Query{})
		if err != nil || p.Total != 1 || len(p.Rows) != 1 || p.Scope.Devices != devices {
			t.Fatalf("saved assessment discovery: %+v %v", p, err)
		}
		got := p.Rows[0]
		if got.Devices != devices || got.LinkedDevices != devices || !got.LinkedScopeComplete || got.Outcomes != outcomes || got.LinkedOutcomes != linked ||
			!got.FirstObservedAt.Equal(first) || !got.LastObservedAt.Equal(last) || !slices.Equal(got.PolicyIDs, want) {
			t.Fatalf("wrong assessment metadata: %+v", got)
		}
		raw, err := json.Marshal(p)
		if err != nil || strings.Contains(string(raw), "private") {
			t.Fatalf("unsafe metadata: %v", err)
		}
	}
	first, last := start.Add(time.Minute), start.Add(2*time.Minute)
	sorted := slices.Clone(policies)
	slices.Sort(sorted)
	check(2, 5, 2, first, last, sorted)
	r.Devices = append(r.Devices, device.Device{ID: "ac-new", Mgmt: netip.MustParseAddr("192.0.2.254"), Platform: h3c.Platform})
	page, err := r.Assessments(t.Context(), Query{})
	if err != nil || page.Scope.Devices != 3 || len(page.Rows) != 1 || page.Rows[0].Devices != 2 ||
		page.Rows[0].LinkedDevices != 2 || page.Rows[0].LinkedScopeComplete {
		t.Fatalf("new controller hidden from current coverage: %+v %v", page, err)
	}
	r.Authorize = func(d device.Device) bool { return d.ID == "ac0" }
	check(1, 4, 1, first, first, policies[:1])
	r.Authorize = func(d device.Device) bool { return d.ID == "ac1" }
	check(1, 1, 1, last, last, policies[1:])
}

func TestAssessmentCountsDistinctWitnessedDevices(t *testing.T) {
	t.Parallel()
	r := stationSamples(t, time.Minute, tunnelSample(t, "Master"), tunnelSample(t, "Backup"))
	key := cache.DeviceKey(r.Devices[0], "")
	ok := assess.Observation{DeviceKey: key, Rule: string(health.RuleRadioBusy), Subject: "ap:private/radio:1",
		Policy: string(evidence.DigestString("policy")), Status: "pass", Severity: "medium",
		ObservationID: environment.ObservationID("stations", key, 1),
		ObservedAt:    time.Date(2025, 1, 1, 0, 1, 0, 0, time.UTC)}
	again := ok
	again.Subject = "ap:private/radio:2"
	missing := ok
	missing.DeviceKey, missing.Status, missing.ObservationID, missing.ObservedAt = cache.DeviceKey(r.Devices[1], ""), "skipped", "", time.Time{}
	if err := environment.PublishOutcomes(t.Context(), filepath.Dir(r.Path), "lab", "stations", []assess.Observation{ok, again, missing}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []Query{{}, {DeviceKey: key}} {
		p, err := r.Assessments(t.Context(), q)
		if err != nil || len(p.Rows) != 1 {
			t.Fatal(p, err)
		}
		row := p.Rows[0]
		if row.Devices != p.Scope.Devices || row.LinkedOutcomes != 2 || row.LinkedDevices != 1 || row.LinkedScopeComplete != (q.DeviceKey == key) {
			t.Fatalf("two outcomes on one AC masked an unobserved AC: %+v", p)
		}
	}
}

func TestAssessmentDiscoveryDoesNotProveRecovery(t *testing.T) {
	t.Parallel()
	const mac = "0200-5e10-0001"
	root := t.TempDir()
	path, err := environment.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "ac1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	r := Reader{Path: path, Environment: "lab", Devices: []device.Device{d}}
	key := cache.DeviceKey(d, "")
	rule := string(health.RuleClientNoIPv4)
	start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	save := func(id, ip, status, revision string, minutes int) {
		t.Helper()
		at := start.Add(time.Duration(minutes) * time.Minute)
		output := capture.Output{Command: h3c.CommandClients, Raw: stationTable(stationRow(mac, ip)), RecordedAt: at}
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{output}}
		receipt := ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{clients}, c, cache.SourceCollected, nil)
		batch := environment.Collection{Module: "wireless", ID: id, Started: at, Finished: at,
			Devices: []environment.Member{{Device: d, Capture: c, Receipt: receipt}}}
		if err := environment.Publish(t.Context(), root, "lab", batch); err != nil {
			t.Fatal(err)
		}
		row := assess.Observation{DeviceKey: key, Rule: rule, Subject: "client:" + mac, Severity: "medium", Status: status,
			ObservationID: environment.ObservationID(id, key, 0), ObservedAt: at, Policy: string(evidence.DigestString(revision))}
		if err := environment.PublishOutcomes(t.Context(), root, "lab", id, []assess.Observation{row}); err != nil {
			t.Fatal(err)
		}
	}
	save("before", "0.0.0.0", "fail", "v1", 0)
	save("valid", "192.0.2.10", "pass", "v1", 1)
	save("changed", "192.0.2.10", "pass", "v2", 2)
	save("unobserved", "unknown", "pass", "v1", 3)
	checkSavedEvent(t, r, start)
	list, err := r.Assessments(t.Context(), Query{Limit: 1})
	if err != nil || list.Total != 4 || list.NextOffset != 1 || len(list.Rows) != 1 ||
		list.Rows[0].CollectionID != "unobserved" || list.Rows[0].LinkedOutcomes != 1 {
		t.Fatalf("linked outcome missing from discovery: %+v %v", list, err)
	}
	for _, tc := range []struct{ id, state string }{
		{"valid", "resolved"}, {"changed", "incomparable"}, {"unobserved", "incomparable"},
	} {
		p, err := r.Compare(t.Context(), Query{Before: "before", After: tc.id, Rule: rule})
		if err != nil || len(p.Rows) != 1 || p.Rows[0].State != tc.state {
			t.Errorf("after %s expected %s: %+v %v", tc.id, tc.state, p, err)
		}
	}
}

func checkSavedEvent(t *testing.T, r Reader, start time.Time) {
	t.Helper()
	r.Freshness = cache.Policy{DefaultTTL: time.Hour}
	var stable string
	for _, after := range []string{"before", "valid", "changed", "unobserved"} {
		q := patrol.Query{After: after, Now: start.Add(5 * time.Minute)}
		if after != "before" {
			q.Before = "before"
		}
		p, err := r.Patrol(t.Context(), q)
		if err != nil || len(p.Items) != 1 {
			t.Fatalf("%s: %v, %d items", after, err, len(p.Items))
		}
		i := p.Items[0]
		link := i.Correlation
		if link == nil || !link.Recorded || link.Stable == "" || stable != "" && link.Stable != stable {
			t.Fatalf("unstable event %s: %+v", after, link)
		}
		stable = link.Stable
		if after == "valid" {
			if !p.Comparable || i.Status != "pass" || i.Change != "resolved" || !link.Previous.Equal(start) || link.Unverified {
				t.Fatalf("missing same-policy pass: %+v %+v", i, link)
			}
		} else if i.Status == "pass" || i.Change == "resolved" {
			t.Fatalf("unsupported pass %s: %+v", after, i)
		}
	}
}
