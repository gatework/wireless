package inspect

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func TestPatrolClocks(t *testing.T) {
	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	policy := cache.Policy{DefaultTTL: 2 * time.Hour, TTL: map[evidence.Dimension]time.Duration{clients: 30 * time.Minute}}
	id := health.RuleCoverageHole
	rules := map[assess.RuleID]assess.Meta{id: {ID: id, Requires: []evidence.Dimension{aps, clients}}}
	evaluationAt := func(status string, ap, client time.Time) evaluation {
		row := assess.Observation{DeviceKey: "controller-key", Rule: string(id), Subject: "controller", Status: status, Policy: "one", ObservationID: status, ObservedAt: ap, SupportingAt: client}
		return evaluation{keys: []string{row.DeviceKey}, samples: map[string]map[evidence.Dimension]time.Time{row.DeviceKey: {aps: ap, clients: client}}, rows: []assess.Observation{row}}
	}
	for _, tc := range []struct {
		name         string
		clientAge    time.Duration
		support      bool
		change, code string
	}{
		{"fresh", 29 * time.Minute, false, "new", ""},
		{"boundary", 30 * time.Minute, false, "new", ""},
		{"client_expired", 30*time.Minute + time.Second, false, "incomparable", "stale_evidence"},
		{"client_future", -time.Second, false, "incomparable", "future_evidence"},
		{"support_expired", time.Minute, true, "incomparable", "stale_evidence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := evaluationAt("pass", now.Add(-2*time.Hour), now.Add(-2*time.Hour))
			b := evaluationAt("fail", now.Add(-35*time.Minute), now.Add(-tc.clientAge))
			if tc.support {
				b.rows[0].SupportingAt = now.Add(-31 * time.Minute)
			}
			p := patrol.Report{Before: "old", After: "new"}
			err := projectPatrol(t.Context(), &p, patrol.Query{Now: now}, a, b, rules, policy)
			if err != nil || len(p.Items) != 1 || p.Items[0].Change != tc.change || tc.code != "" && !slices.Contains(p.Gaps, tc.code) {
				t.Fatalf("%+v: %v", p, err)
			}
			if p.Items[0].Identity == "" || len(p.Items[0].Dimensions) == 0 {
				t.Fatal("patrol lost the review selector or required dimensions")
			}
			item := p.Items[0]
			if tc.code == "stale_evidence" && (item.Status != "fail" || item.Confirmation != ConfirmationNeedsVerification || item.Impact != 0 || !slices.Contains(item.Gaps, tc.code)) {
				t.Fatal("stale failure ranked as confirmed impact", item)
			}
			if tc.code == "" && (item.Confirmation != ConfirmationObserved || item.Impact != 1) {
				t.Fatal("fresh failure lost confirmed impact", item)
			}
			if tc.code == "future_evidence" && p.Items[0].Status != "unknown" {
				t.Fatal(p.Items)
			}
		})
	}
}

func TestPatrolRegistrationContinuity(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	rules, err := catalog()
	if err != nil {
		t.Fatal(err)
	}
	policy := cache.Policy{DefaultTTL: time.Hour}
	batch := func(at time.Time, device, status, subject string, inventory ...wireless.AccessPoint) evaluation {
		row := assess.Observation{DeviceKey: device, Rule: string(health.RuleAPNotRunning), Subject: "ap:east/" + subject,
			Status: status, Policy: "stable", ObservationID: status, ObservedAt: at}
		e := evaluation{keys: []string{device}, rows: []assess.Observation{row}, hardware: map[string]hardware{},
			samples: map[string]map[evidence.Dimension]time.Time{device: {aps: at}}}
		e.recordHardware(device, inventory)
		return e
	}
	for _, tc := range []struct {
		name, before, after, device, want string
		duplicate                         bool
	}{
		{"unique", "SN01", "SN01", "ac1", "resolved", false},
		{"changed", "SN01", "SN02", "ac1", "incomparable", false},
		{"placeholder", "unknown", "unknown", "ac1", "incomparable", false},
		{"duplicate", "SN01", "SN01", "ac1", "incomparable", true},
		{"other controller", "SN01", "SN01", "ac2", "incomparable", false},
	} {
		idle := wireless.AccessPoint{Name: "east", Serial: tc.before}
		running := wireless.AccessPoint{Name: "east", Serial: tc.after, MAC: wireless.MAC{2, 0, 0, 0, 0, 1}}
		inventory := []wireless.AccessPoint{running}
		if tc.duplicate {
			inventory = append(inventory, wireless.AccessPoint{Name: "west", Serial: tc.after})
		}
		a := batch(now.Add(-time.Minute), "ac1", "fail", "serial:"+tc.before, idle)
		b := batch(now, tc.device, "pass", "mac:"+running.MAC.String(), inventory...)
		p := patrol.Report{Before: "old", After: "new"}
		err := projectPatrol(t.Context(), &p, patrol.Query{Now: now}, a, b, rules, policy)
		if err != nil || len(p.Items) != 1 || p.Items[0].Change != tc.want {
			t.Fatalf("%s: %+v, %v", tc.name, p, err)
		}
	}
}

func TestPatrolTunnelEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		reused bool
		want   int
	}{{false, 2}, {true, 4}} {
		a, b := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
		b.reused = tc.reused
		r := stationSamples(t, 0, a, b)
		p := patrolStations(t, r, "")
		// A real duplicate contributes one subject on each controller.
		duplicates := 0
		for _, item := range p.Items {
			if item.Rule == string(health.RuleDuplicateMAC) && item.Status == "fail" {
				if item.Impact != 0 || item.Unit != "" {
					t.Fatal("duplicate claim is not a confirmed impact", item)
				}
				duplicates++
			}
		}
		if duplicates != tc.want {
			t.Fatalf("reused=%t, duplicate rows=%d, want %d: %+v", tc.reused, duplicates, tc.want, p.Gaps)
		}
	}
}

func TestPatrolDuplicateMACWithIncompleteFleet(t *testing.T) {
	t.Parallel()
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	reused := backup
	reused.reusedClients = true
	for _, tc := range []struct {
		name          string
		before, after []stationSample
		want          int
	}{
		{"smaller baseline", []stationSample{master}, []stationSample{master, backup}, 2},
		{"reused baseline", []stationSample{master, reused}, []stationSample{master, backup}, 2},
		{"reused current", []stationSample{master, backup}, []stationSample{master, reused}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root, now := t.TempDir(), stationTime()
			publishStations(t, root, "earlier", now.Add(-time.Minute), 0, tc.before...)
			r := publishStations(t, root, "stations", now, 0, tc.after...)
			p := patrolStations(t, r, "earlier")
			var n int
			for _, item := range p.Items {
				if item.Rule != string(health.RuleDuplicateMAC) {
					continue
				}
				n++
				if item.Status != "fail" || item.Change != "incomparable" || item.Impact != 0 ||
					len(item.Evidence) != 1 {
					t.Fatalf("unverified baseline affected the current claim: %+v", item)
				}
			}
			if n != tc.want || !slices.Contains(p.Gaps, "risk_evidence_incomplete") {
				t.Fatalf("got %d duplicate claims, want %d, gaps %v", n, tc.want, p.Gaps)
			}
		})
	}
}

func TestPatrolStoredFleetEvidence(t *testing.T) {
	t.Parallel()
	rules, err := catalog()
	if err != nil {
		t.Fatal(err)
	}
	now := stationTime()
	sweep := func(id string, at time.Time, fleet bool) evaluation {
		return evaluation{
			keys: []string{"ac1", "ac2"}, fleet: fleet,
			samples: map[string]map[evidence.Dimension]time.Time{"ac1": {clients: at}, "ac2": {clients: at}},
			rows: []assess.Observation{{
				DeviceKey: "ac1", Rule: string(health.RuleDuplicateMAC), Subject: "client:02:00:5e:10:00:01",
				Status: "fail", Policy: "stable", ObservationID: id, ObservedAt: at,
			}},
		}
	}
	for _, tc := range []struct {
		fleet    bool
		change   string
		evidence []string
	}{
		{false, "incomparable", []string{"current"}},
		{true, "persistent", []string{"baseline", "current"}},
	} {
		a := sweep("baseline", now.Add(-time.Minute), tc.fleet)
		b := sweep("current", now, true)
		p := patrol.Report{Before: "before", After: "after"}
		err := projectPatrol(t.Context(), &p, patrol.Query{Now: now}, a, b, rules, cache.Policy{DefaultTTL: time.Hour})
		if err != nil || len(p.Items) != 1 || p.Items[0].Change != tc.change ||
			p.Items[0].Status != "fail" || !slices.Equal(p.Items[0].Evidence, tc.evidence) {
			t.Fatalf("fleet=%t: %+v %v", tc.fleet, p, err)
		}
	}
}

func TestPatrolIdleNeedsVerification(t *testing.T) {
	t.Parallel()
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	const idle = "State                         : Idle"
	for _, sample := range []*stationSample{&master, &backup} {
		sample.aps = strings.Replace(sample.aps, idle, idle+"\nBackup type: Idle", 1)
	}
	for _, fleet := range [][]stationSample{{master}, {master, backup}} {
		r := stationSamples(t, 0, fleet...)
		p := patrolStations(t, r, "")
		idle, echo := 0, 0
		for _, item := range p.Items {
			switch item.Rule {
			case string(health.RuleAPNotRunning):
				idle++
				if item.Confirmation != ConfirmationNeedsVerification || item.NextAction == nil || item.NextAction.Operation != "wireless.ap.peers" {
					t.Fatalf("missing registration review: %+v", item)
				}
				args := item.NextAction.Arguments
				peers, err := r.APPeers(t.Context(), Query{CollectionID: args["collection_id"], DeviceKey: args["device_key"], APKey: args["ap_key"]})
				if err != nil || len(peers.Rows) != 1 {
					t.Fatalf("invalid peer replay: %+v %v", peers, err)
				}
				if item.Status != "fail" || item.Severity != "high" || item.Impact != 0 || item.Unit != "" ||
					!strings.Contains(item.Summary, "影响待核") || len(item.Evidence) == 0 {
					t.Errorf("idle registration does not prove a physical outage: %+v", item)
				}
			case string(health.RuleAPEchoLoss):
				echo++
				if item.Status != "fail" || item.Severity != "medium" || item.Impact != 1 || item.Unit != "条 CAPWAP 隧道" {
					t.Errorf("missing controller-specific echo evidence: %+v", item)
				}
			}
		}
		if idle != len(fleet) || echo != len(fleet) {
			t.Fatalf("%d controllers, idle=%d echo=%d", len(fleet), idle, echo)
		}
	}
}

func patrolStations(t *testing.T, r *Reader, before string) patrol.Report {
	t.Helper()
	q := patrol.Query{Before: before, After: "stations", Now: stationTime().Add(time.Minute)}
	in, err := health.New(assess.Policy{}, nil, health.Options{Quality: r.Models.Quality, Roaming: r.Models.Roaming})
	if err != nil {
		t.Fatal(err)
	}
	r.Inspector = in
	r.Freshness = cache.Policy{DefaultTTL: time.Hour}
	p, err := r.Patrol(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// With equal severity and no baseline, the stale object would otherwise win
// the lexical tie on a one-line duty page.
func TestPatrolCLIConfirmedImpactFirst(t *testing.T) {
	t.Parallel()
	read := func(ctx context.Context, q patrol.Query) (patrol.Report, error) {
		id := health.RuleCoverageHole
		rules := map[assess.RuleID]assess.Meta{id: {ID: id, Requires: []evidence.Dimension{aps, clients}}}
		b := evaluation{keys: []string{"a-stale", "z-current"}, samples: map[string]map[evidence.Dimension]time.Time{}}
		for i, key := range b.keys {
			at := q.Now.Add(time.Duration(i-1) * time.Hour)
			b.samples[key] = map[evidence.Dimension]time.Time{aps: at, clients: at}
			b.rows = append(b.rows, assess.Observation{DeviceKey: key, Rule: string(id), Subject: "controller", Status: "fail", Policy: "one", ObservationID: key, ObservedAt: at})
		}
		p := patrol.Report{After: "current"}
		err := projectPatrol(ctx, &p, q, evaluation{}, b, rules, cache.Policy{DefaultTTL: 30 * time.Minute})
		return p, err
	}
	cmd := patrol.Command("wireless", read, bootstrap.Env{Home: t.TempDir(), Environ: map[string]string{}})
	cmd.Flags().Bool("json", false, "")
	cmd.SetArgs([]string{"--json", "--limit", "1"})
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	var output strings.Builder
	cmd.SetOut(&output)
	err := cmd.ExecuteContext(t.Context())
	if _, ok := patrol.ExitCode(err); !ok {
		t.Fatal("missing findings outcome", err)
	}
	var doc struct {
		Result patrol.Page `json:"result"`
	}
	if err := json.Unmarshal([]byte(output.String()), &doc); err != nil {
		t.Fatal(err)
	}
	p := doc.Result
	if p.Failures != 2 || p.NeedsVerification != 1 || len(p.Items) != 1 || p.Items[0].Subject != "z-current" || p.Items[0].Confirmation != ConfirmationObserved {
		t.Fatal("stale failure outranked current evidence", p)
	}
}
