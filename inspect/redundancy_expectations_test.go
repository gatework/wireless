package inspect

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
)

func configureRedundancy(t *testing.T, r *Reader, groups ...RedundancyGroup) {
	t.Helper()
	var err error
	r.RedundancyExpectations, err = NewRedundancyExpectations(groups)
	if err != nil {
		t.Fatal(err)
	}
	r.Freshness = cache.Policy{DefaultTTL: time.Hour}
}

func TestRedundancyComparesRunningTunnels(t *testing.T) {
	t.Parallel()
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	empty := stationSample{aps: "Total number of APs: 0\n", clients: stationTable()}
	dual := RedundancyGroup{Mode: "dual", Devices: []string{"ac1", "ac0"}}
	for _, tc := range []struct {
		name, verdict, reason string
		samples               []stationSample
		skew                  time.Duration
		group                 RedundancyGroup
		paired, conflicts     int
		unverified            int
	}{
		{"dual", "match", "paired", []stationSample{master, backup}, wireless.TunnelWindow, dual, 1, 0, 0},
		{"reversed", "match", "paired", []stationSample{backup, master}, 0, dual, 1, 0, 0},
		{"conflict", "mismatch", "role_conflict", []stationSample{master, master}, 0, dual, 0, 1, 0},
		{"master only", "unknown", "peer_unverified", []stationSample{master, empty}, 0, dual, 0, 0, 1},
		{"backup only", "unknown", "peer_unverified", []stationSample{empty, backup}, 0, dual, 0, 0, 1},
		{"empty", "unknown", "no_running_ap", []stationSample{empty, empty}, 0, dual, 0, 0, 0},
		{"competitor", "unknown", "peer_unverified", []stationSample{master, backup, backup}, 0, dual, 0, 0, 2},
		{"skew", "unknown", "observation_time_mismatch", []stationSample{master, backup}, wireless.TunnelWindow + time.Second, dual, 0, 0, 0},
		{"single", "not_applicable", "single_entry", []stationSample{master}, 0, RedundancyGroup{"single", []string{"ac0"}}, 0, 0, 0},
		{"stack", "not_applicable", "single_entry", []stationSample{master}, 0, RedundancyGroup{"stack", []string{"ac0"}}, 0, 0, 0},
		{"stack backup", "unknown", "peer_unverified", []stationSample{backup}, 0, RedundancyGroup{"stack", []string{"ac0"}}, 0, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := publishStations(t, t.TempDir(), "batch", time.Now().UTC().Add(-time.Hour/2), tc.skew, tc.samples...)
			configureRedundancy(t, r, tc.group)
			for _, q := range []Query{{}, {CollectionID: "batch"}} {
				p, row := readRedundancy(t, r, q)
				if len(row.Expectations) != 1 || len(p.Gaps) != 0 || row.Historical != (q.CollectionID != "") {
					t.Fatalf("unusable comparison: %+v", p)
				}
				c := row.Expectations[0]
				if c.Mode != tc.group.Mode || c.Verdict != tc.verdict || c.Reason != tc.reason ||
					c.Paired != tc.paired || c.RoleConflicts != tc.conflicts || c.Unverified != tc.unverified ||
					c.UnexpectedPeers != 0 || len(c.DeviceKeys) != len(tc.group.Devices) || len(c.EvidenceRefs) != len(c.DeviceKeys) {
					t.Fatalf("unexpected verdict: %+v", c)
				}
				for _, key := range c.DeviceKeys {
					if !slices.Contains(c.EvidenceRefs, environment.ObservationID("batch", key, 1)) {
						t.Fatalf("missing AP evidence: %+v", c)
					}
				}
			}
		})
	}
}

func TestRedundancyUnexpectedPeerKeepsEvidence(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Add(-time.Minute)
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	other := master
	other.aps = strings.NewReplacer("SN0001", "SN0099", "0200-5e20-0010", "0200-5e20-0099").Replace(master.aps)
	r := publishStations(t, t.TempDir(), "batch", now, 0, master, other, backup)
	_, plain := readRedundancy(t, r, Query{})
	if plain.Expectations != nil {
		t.Fatalf("unsolicited intent: %+v", plain.Expectations)
	}
	devices := []string{"ac0", "ac1"}
	configureRedundancy(t, r, RedundancyGroup{"dual", devices}, RedundancyGroup{"stack", []string{"ac2"}})
	devices[0] = "ac2"
	_, row := readRedundancy(t, r, Query{})
	if row.Paired != 1 || row.Objects != plain.Objects || row.Observations != plain.Observations ||
		len(row.Expectations) != 2 || len(row.Samples) == 0 || row.Samples[0].Relation != "paired" {
		t.Fatalf("unexpected pair lost: %+v", row)
	}
	for i, c := range row.Expectations {
		if c.Verdict != "mismatch" || c.Reason != "unexpected_peer" || c.UnexpectedPeers != 1 ||
			c.Paired != 0 || c.Unverified != 1-i || len(c.EvidenceRefs) != len(c.DeviceKeys)+1 {
			t.Fatalf("wrong group: %+v", c)
		}
		for _, ref := range row.Samples[0].EvidenceRefs {
			if !slices.Contains(c.EvidenceRefs, ref) {
				t.Fatal("unexpected peer missing proof", c, ref)
			}
		}
	}
}

func TestRedundancyExpectationsRespectBothIdentities(t *testing.T) {
	t.Parallel()
	for _, archived := range []bool{false, true} {
		r := publishStations(t, t.TempDir(), "batch", time.Now().UTC().Add(-time.Minute), 0,
			tunnelSample(t, "Master"), tunnelSample(t, "Backup"))
		configureRedundancy(t, r, RedundancyGroup{"dual", []string{"ac0", "ac1"}}, RedundancyGroup{"stack", []string{"private-controller"}})
		hidden := cache.DeviceKey(r.Devices[0], "")
		visible := cache.DeviceKey(r.Devices[1], "")
		r.Devices[0].Site = "moved"
		r.Authorize = func(d device.Device) bool { return d.ID != "ac0" || (d.Site == "moved") == archived }
		p, row := readRedundancy(t, r, Query{CollectionID: "batch"})
		if len(row.Expectations) != 1 {
			t.Fatal("wrong number of visible groups", row)
		}
		c := row.Expectations[0]
		if c.Verdict != "unknown" || c.Reason != "scope_incomplete" || !slices.Equal(c.DeviceKeys, []string{visible}) ||
			!slices.Equal(c.EvidenceRefs, []string{environment.ObservationID("batch", visible, 1)}) {
			t.Fatal("inferred a peer with insufficient scope", c)
		}
		data, err := json.Marshal(p)
		if err != nil || strings.Contains(string(data), hidden) ||
			strings.Contains(string(data), environment.ObservationID("batch", hidden, 1)) || strings.Contains(string(data), `"ac0"`) {
			t.Fatal("disclosed hidden device", err)
		}
	}
}

func TestRedundancyExpectationsRequireFreshProof(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	now := time.Now().UTC().Add(-time.Minute * 10)
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	r := publishStations(t, root, "complete", now, 0, master, backup)
	configureRedundancy(t, r, RedundancyGroup{"dual", []string{"ac0", "ac1"}})
	backup.reused = true
	publishStations(t, root, "newer", now.Add(time.Minute), 0, master, backup)
	for _, tc := range []struct {
		name, id, reason string
		ttl              time.Duration
	}{
		{"reused", "newer", "collected_required", time.Hour},
		{"automatic fallback", "", "latest_incomplete", time.Hour},
		{"stale", "complete", "stale_evidence", time.Minute},
		{"no policy", "complete", "missing_freshness", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reader := *r
			reader.Freshness.DefaultTTL = tc.ttl
			p, row := readRedundancy(t, &reader, Query{CollectionID: tc.id})
			if len(row.Expectations) != 1 || row.Expectations[0].Verdict != "unknown" ||
				row.Expectations[0].Reason != tc.reason || row.Expectations[0].Paired != 0 || !slices.Contains(p.Gaps, tc.reason) ||
				!slices.Contains(p.EvidenceIssues[0].AffectedFields, "expectations") {
				t.Fatal("ineligible evidence supported a verdict", p)
			}
		})
	}
}

func TestRedundancyExpectationsPartialHeader(t *testing.T) {
	t.Parallel()
	r := publishStations(t, t.TempDir(), "partial", time.Now().UTC().Add(-time.Minute), 0, tunnelSample(t, "Master"))
	r.Devices = append(r.Devices, device.Device{ID: "ac1", Platform: r.Devices[0].Platform, Mgmt: r.Devices[0].Mgmt.Next()})
	configureRedundancy(t, r, RedundancyGroup{"dual", []string{"ac0", "ac1"}})
	p, row := readRedundancy(t, r, Query{})
	if row.Complete || len(p.Observations) != 0 || len(row.Expectations) != 1 || row.Expectations[0].Verdict != "unknown" ||
		row.Expectations[0].Reason != "scope_incomplete" || len(row.Expectations[0].EvidenceRefs) != 0 ||
		!slices.Equal(row.Expectations[0].DeviceKeys, []string{cache.DeviceKey(r.Devices[0], "")}) {
		t.Fatalf("header inferred an unobserved relationship: %+v", p)
	}
}
