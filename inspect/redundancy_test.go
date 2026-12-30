package inspect

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
)

func readRedundancy(t *testing.T, r *Reader, q Query) (Page[Redundancy], Redundancy) {
	t.Helper()
	p, err := r.Redundancy(t.Context(), q)
	if err != nil || p.Total != 1 || len(p.Rows) != 1 || !p.Scope.AuthorizedOnly || p.Scope.Devices != p.Rows[0].Members {
		t.Fatalf("bad redundancy page: %+v %v", p, err)
	}
	assertProjection(t, p)
	row := p.Rows[0]
	if row.Observations != row.Objects+row.Paired+row.SharedIdle ||
		row.Objects != row.Paired+row.SharedIdle+row.RoleConflicts*2+row.MasterOnly+row.BackupOnly+row.Unknown {
		t.Fatalf("counts disagree: %+v", row)
	}
	for _, o := range p.Observations {
		if o.CollectionID != p.Scope.CollectionID || o.Dimension != aps {
			t.Fatal("foreign evidence", o)
		}
	}
	for _, sample := range row.Samples {
		target := Query{CollectionID: p.Scope.CollectionID, DeviceKey: sample.Object.DeviceKey, APKey: sample.Object.APKey}
		peer, err := r.APPeers(t.Context(), target)
		if err != nil || len(peer.Rows) != 1 || !reflect.DeepEqual(sample, peer.Rows[0]) {
			t.Fatalf("sample cannot be reproduced: %+v %+v %v", sample, peer, err)
		}
	}
	return p, row
}

func TestRedundancyReconcilesBeforePagination(t *testing.T) {
	t.Parallel()
	a, b := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	const idle = "State                         : Idle"
	for _, s := range []*stationSample{&a, &b} {
		s.aps = strings.Replace(s.aps, idle, idle+"\nBackup type: Idle", 1)
		s.reusedClients = true // No client evidence is needed.
	}
	r := stationSamples(t, wireless.TunnelWindow, a, b)
	r.Freshness = cache.Policy{DefaultTTL: time.Hour}
	p, row := readRedundancy(t, r, Query{Limit: 1})
	if !row.Complete || !row.Stale || !row.Historical || row.Selected != 2 || row.Members != 2 ||
		row.Latest == nil || row.Latest.ID != "stations" || row.Observations != 4 || row.Objects != 2 ||
		row.Paired != 1 || row.SharedIdle != 1 || len(row.Samples) != 0 || row.Unknown != 0 ||
		!row.First.Equal(stationTime().Add(wireless.TunnelWindow)) || row.Last.Sub(row.First) != wireless.TunnelWindow ||
		!slices.Equal(p.Gaps, []string{"stale_evidence"}) || len(p.Observations) != 2 {
		t.Fatalf("wrong AP inventory: %+v", p)
	}
	empty, err := r.Redundancy(t.Context(), Query{Offset: 1})
	if err != nil || empty.Total != 1 || len(empty.Rows) != 0 || empty.NextOffset != 0 ||
		!slices.Equal(empty.Gaps, p.Gaps) || !slices.Equal(empty.Observations, p.Observations) {
		t.Fatal("pagination changed evidence", empty, err)
	}
}

func TestRedundancyUsesOneVerifiedCollection(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	now := time.Now().UTC().Add(-10 * time.Minute)
	a, b := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	r := publishStations(t, root, "full", now, 0, a, b)
	r.Freshness = cache.Policy{DefaultTTL: time.Second, TTL: map[evidence.Dimension]time.Duration{aps: time.Hour}}
	p, row := readRedundancy(t, r, Query{})
	if !row.Complete || row.Historical || row.Stale || row.Paired != 1 || len(p.Gaps) != 0 {
		t.Fatal(p)
	}
	b.reused = true
	publishStations(t, root, "reused", now.Add(time.Minute), 0, a, b)
	publishStations(t, root, "partial", now.Add(2*time.Minute), 0, a)
	p, row = readRedundancy(t, r, Query{})
	if p.Scope.CollectionID != "full" || !row.Complete || !row.Historical || row.Stale || row.Paired != 1 ||
		row.Latest == nil || row.Latest.ID != "partial" || row.Latest.Members != 1 || row.Members != 2 ||
		!slices.Contains(p.Gaps, "latest_incomplete") || len(p.Observations) != 2 {
		t.Fatalf("fallback hid latest attempt or mixed batches: %+v", p)
	}
	for id, gap := range map[string]string{"partial": "partial_inventory", "reused": "collected_required"} {
		p, row = readRedundancy(t, r, Query{CollectionID: id})
		if p.Scope.CollectionID != id || row.Latest != nil || row.Complete || !row.Historical ||
			row.Objects != 0 || row.Paired != 0 || len(row.Samples) != 0 || !slices.Contains(p.Gaps, gap) {
			t.Fatalf("fixed replay silently substituted another collection: %+v", p)
		}
	}
	if _, err := r.Redundancy(t.Context(), Query{CollectionID: "absent"}); !errors.Is(err, environment.ErrReplayUnavailable) {
		t.Fatal("missing pinned collection fell back", err)
	}
}

func TestRedundancyNoCompleteBatch(t *testing.T) {
	t.Parallel()
	a, b := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	reused := b
	reused.reused = true
	warning := b
	warning.aps = strings.Replace(warning.aps, "number of APs: 2", "number of APs: 3", 1)
	for _, tc := range []struct {
		name, gap string
		peer      stationSample
		skew      time.Duration
	}{
		{"reused", "collected_required", reused, 0},
		{"missing", "incomplete_access_points", stationSample{clients: b.clients}, 0},
		{"truncated", "decode_warning_access_points", warning, 0},
		{"skewed", "observation_time_mismatch", b, 31 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := stationSamples(t, tc.skew, a, tc.peer)
			for _, q := range []Query{{}, {CollectionID: "stations"}} {
				p, row := readRedundancy(t, r, q)
				if row.Complete || p.Scope.CollectionID != "stations" || row.Observations != 0 ||
					row.BackupOnly != 0 || row.MasterOnly != 0 || len(row.Samples) != 0 || !slices.Contains(p.Gaps, tc.gap) {
					t.Fatal(p)
				}
				if (row.Latest == nil) != (q.CollectionID != "") {
					t.Fatal("unexpected discovery on replay", p)
				}
			}
		})
	}
}

func TestRedundancyBoundsCandidateReplays(t *testing.T) {
	t.Parallel()
	root, at := t.TempDir(), stationTime()
	a, b := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	r := publishStations(t, root, "full", at, 0, a, b)
	b.reused = true
	for i, id := range []string{"first", "second", "latest"} {
		publishStations(t, root, id, at.Add(time.Duration(i+1)*time.Minute), 0, a, b)
	}
	p, row := readRedundancy(t, r, Query{})
	if row.Complete || row.Paired != 0 || p.Scope.CollectionID != "latest" || !slices.Contains(p.Gaps, "collected_required") {
		t.Fatal("replay budget bypassed or gap from wrong collection", p)
	}
	p, row = readRedundancy(t, r, Query{CollectionID: "full"})
	if !row.Complete || row.Paired != 1 || row.Latest != nil || !row.Historical {
		t.Fatal("explicit historical replay unavailable", p)
	}
}

func TestRedundancyUnresolvedClaims(t *testing.T) {
	t.Parallel()
	a, b := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	late := b
	late.apDelay = wireless.TunnelWindow + time.Second
	changed := b
	changed.aps = strings.Replace(changed.aps, "SN0001", "SN0034", 1)
	for _, samples := range [][]stationSample{{a, b, a}, {a, late}, {a, changed}, {a, tunnelSample(t, "private-controller")}} {
		r := stationSamples(t, 0, samples...)
		p, row := readRedundancy(t, r, Query{})
		if !row.Complete || row.Paired != 0 || row.RoleConflicts != 0 || row.MasterOnly != 0 || row.BackupOnly != 0 ||
			row.Unknown != len(samples)*2 || len(row.Samples) != len(samples) {
			t.Fatalf("unproven claim became a relationship: %+v", p)
		}
		for _, sample := range row.Samples {
			if sample.Relation != "unverified" || sample.Peer != nil {
				t.Fatal(sample)
			}
		}
	}
}

func TestRedundancyPrioritizesConflicts(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"Master", "Backup"} {
		a := tunnelSample(t, role)
		var samples []stationSample
		for i, side := range []string{"Master", "Master", "Master", "Backup"} {
			s := tunnelSample(t, side)
			s.aps = strings.NewReplacer("SN0001", fmt.Sprintf("SN%04d", 20+i),
				"0200-5e20-0010", fmt.Sprintf("0200-5e20-%04d", 20+i)).Replace(s.aps)
			samples = append(samples, s)
		}
		r := stationSamples(t, 0, append(samples, a, a)...)
		p, row := readRedundancy(t, r, Query{})
		if !row.Complete || row.Objects != 12 || row.RoleConflicts != 1 || row.MasterOnly != 3 ||
			row.BackupOnly != 1 || row.Unknown != 6 || len(row.Samples) != 3 ||
			row.Samples[0].Relation != "role_conflict" || len(row.Samples[0].EvidenceRefs) != 2 ||
			row.Samples[1].TunnelRole != "backup" || row.Samples[2].TunnelRole != "master" {
			t.Fatalf("bad sample priority: %+v", p)
		}
	}
}

func TestRedundancyAuthorizesCurrentAndArchived(t *testing.T) {
	t.Parallel()
	for _, archived := range []bool{false, true} {
		r := stationSamples(t, 0, tunnelSample(t, "Master"), tunnelSample(t, "Backup"))
		hidden := peerQuery(r, 0, "AP-1F-01")
		r.Devices[0].Site = "moved"
		r.Authorize = func(d device.Device) bool { return d.ID != "ac0" || (d.Site == "moved") == archived }
		for _, q := range []Query{{}, {CollectionID: "stations"}} {
			p, row := readRedundancy(t, r, q)
			if q.CollectionID == "" && (row.Latest == nil || row.Latest.Members != 1) || q.CollectionID != "" && row.Latest != nil {
				t.Fatal("unexpected attempt", p)
			}
			if row.Members != 1 || row.Paired != 0 || row.RoleConflicts != 0 ||
				row.Complete == archived || archived && (row.Selected != 2 || !slices.Contains(p.Gaps, "partial_inventory")) ||
				!archived && (row.Selected != 1 || row.BackupOnly != 1) {
				t.Fatalf("authorization mixed members: %+v", p)
			}
			data, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{hidden.APKey, hidden.DeviceKey, environment.ObservationID("stations", hidden.DeviceKey, 1), `"master"`} {
				if strings.Contains(string(data), key) {
					t.Fatal("disclosed hidden relationship")
				}
			}
		}
	}
}

func TestRedundancyBeforeFirstCollection(t *testing.T) {
	t.Parallel()
	r := stationSamples(t, 0, tunnelSample(t, "Master"))
	r.Path = filepath.Join(t.TempDir(), "absent.sqlite")
	for _, q := range []Query{{DeviceKey: "ac0"}, {APID: 1}, {InventoryOnly: true}, {CollectionID: "bad id"}, {Limit: 101}, {Offset: -1}} {
		if _, err := r.Redundancy(t.Context(), q); !errors.Is(err, ErrQuery) {
			t.Fatal("unsupported filters reached storage", q, err)
		}
	}
	p, err := r.Redundancy(t.Context(), Query{})
	if err != nil || p.Scope.Devices != 1 || p.Total != 0 || !slices.Contains(p.Gaps, "observation_unavailable") {
		t.Fatal(p, err)
	}
	if _, err := r.Redundancy(t.Context(), Query{CollectionID: "pinned"}); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fixed replay substituted empty scope", err)
	}
	if _, err := os.Stat(r.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created missing store", err)
	}
}
