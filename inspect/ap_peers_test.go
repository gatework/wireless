package inspect

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
)

func peerQuery(r *Reader, index int, ap string) Query {
	key := cache.DeviceKey(r.Devices[index], "")
	return Query{CollectionID: "stations", DeviceKey: key, APKey: APKey(key, ap)}
}

func TestAPPeersExplainFleetList(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, left, right, ap, state, relation string
	}{
		{"running", "master", "backup", "AP-1F-01", "Run", "paired"},
		{"shared registration", "master", "backup", "AP-2F-01", "Idle", "shared_idle"},
		{"two masters", "master", "master", "AP-1F-01", "Run", "role_conflict"},
		{"two backups", "backup", "backup", "AP-1F-01", "Run", "role_conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b := tunnelSample(t, tc.left), tunnelSample(t, tc.right)
			roles := []string{tc.left, tc.right}
			if tc.state == "Idle" {
				for _, sample := range []*stationSample{&a, &b} {
					const idle = "State                         : Idle"
					sample.aps = strings.Replace(sample.aps, idle, idle+"\nBackup type: Idle", 1)
				}
				roles = []string{"idle", "idle"}
			}
			r := stationSamples(t, wireless.TunnelWindow, a, b)
			fleet, err := r.AccessPoints(t.Context(), Query{CollectionID: "stations"})
			if err != nil {
				t.Fatal(err)
			}
			for i := range 2 {
				q := peerQuery(r, i, tc.ap)
				other := peerQuery(r, 1-i, tc.ap)
				page, err := r.APPeers(t.Context(), q)
				if err != nil || page.Total != 1 || len(page.Rows) != 1 || len(page.Gaps) != 0 ||
					page.Scope.Devices != 2 || page.Scope.DeviceKey != q.DeviceKey || page.Scope.APKey != q.APKey {
					t.Fatalf("unexpected AP relationship: %+v, %v", page, err)
				}
				row := page.Rows[0]
				want := ObjectRef{Kind: "ap", DeviceKey: q.DeviceKey, APKey: q.APKey}
				peer := ObjectRef{Kind: "ap", DeviceKey: other.DeviceKey, APKey: other.APKey}
				included := slices.ContainsFunc(fleet.Rows, func(ap AccessPoint) bool { return ap.Object == want })
				if row.Object != want || row.Peer == nil || *row.Peer != peer || row.Included != included ||
					row.Relation != tc.relation || row.State != tc.state || row.PeerState != tc.state ||
					row.TunnelRole != roles[i] || row.PeerTunnelRole != roles[1-i] {
					t.Fatalf("incorrect projection from side %d: %+v", i, row)
				}
				refs := []string{environment.ObservationID(q.CollectionID, q.DeviceKey, 1), environment.ObservationID(q.CollectionID, other.DeviceKey, 1)}
				if !slices.Equal(row.EvidenceRefs, refs) || len(page.Observations) != len(refs) {
					t.Fatalf("unexpected AP evidence: %+v", page)
				}
				for j, observed := range page.Observations {
					if observed.ID != refs[j] || observed.Dimension != aps || observed.Source != cache.SourceCollected {
						t.Fatalf("wrong evidence for AP peer: %+v", observed)
					}
				}
				assertProjection(t, page)
			}
		})
	}
}

func TestAPPeersStayWithinAuthorization(t *testing.T) {
	t.Parallel()
	for _, archived := range []bool{false, true} {
		r := stationSamples(t, 0, tunnelSample(t, "Master"), tunnelSample(t, "Backup"))
		master, backup := peerQuery(r, 0, "AP-1F-01"), peerQuery(r, 1, "AP-1F-01")
		r.Devices[0].Site = "moved"
		r.Authorize = func(d device.Device) bool { return d.ID != "ac0" || (d.Site == "moved") == archived }
		page, err := r.APPeers(t.Context(), backup)
		if err != nil || page.Scope.Devices != 1 || page.Total != 1 || len(page.Rows) != 1 || !page.Rows[0].Included ||
			page.Rows[0].Peer != nil || page.Rows[0].Relation != "unverified" || page.Rows[0].TunnelRole != "backup" ||
			len(page.Observations) != 1 || !slices.Equal(page.Gaps, []string{"peer_unverified"}) {
			t.Fatalf("unauthorized master affected backup: %+v %v", page, err)
		}
		if len(page.EvidenceIssues) != 1 || page.EvidenceIssues[0].Dimension != aps ||
			page.EvidenceIssues[0].Effect != "unconfirmed" || !slices.Contains(page.EvidenceIssues[0].AffectedFields, "peer") {
			t.Fatalf("missing scope of uncertainty: %+v", page.EvidenceIssues)
		}
		encoded, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, token := range []string{master.APKey, master.DeviceKey, environment.ObservationID(master.CollectionID, master.DeviceKey, 1), "master"} {
			if strings.Contains(string(encoded), token) {
				t.Fatal("hidden relationship disclosed")
			}
		}
		if p, err := r.APPeers(t.Context(), master); !errors.Is(err, environment.ErrReplayUnavailable) || len(p.Observations) != 0 {
			t.Fatalf("unauthorized subject was available: %+v %v", p, err)
		}
	}
}

func TestAPPeersIdleRegistrationAloneCannotEstablishPair(t *testing.T) {
	t.Parallel()
	s := tunnelSample(t, "Master")
	const idle = "State                         : Idle"
	s.aps = strings.Replace(s.aps, idle, idle+"\nBackup type: Idle", 1)
	r := stationSamples(t, 0, s, s)
	page, err := r.APPeers(t.Context(), peerQuery(r, 1, "AP-2F-01"))
	if err != nil || len(page.Rows) != 1 || !page.Rows[0].Included || page.Rows[0].TunnelRole != "idle" ||
		page.Rows[0].Relation != "unverified" || page.Rows[0].Peer != nil || !slices.Contains(page.Gaps, "peer_unverified") {
		t.Fatalf("unconfirmed controllers elected an idle representative: %+v %v", page, err)
	}
}

func TestAPPeersIgnoreUnrelatedNamesakes(t *testing.T) {
	t.Parallel()
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	// The real pair uses different controller-local AP IDs. The third
	// controller has the same name and ID as the subject on other hardware.
	namesake := master
	namesake.aps = strings.NewReplacer("SN0001", "SN0099", "0200-5e20-0010", "0200-5e20-0099").Replace(master.aps)
	backup.aps = strings.Replace(backup.aps, "AP ID                         : 3", "AP ID : 9", 1)
	r := stationSamples(t, 0, master, namesake, backup)
	q := peerQuery(r, 0, "AP-1F-01")
	peer := peerQuery(r, 2, "AP-1F-01")
	page, err := r.APPeers(t.Context(), q)
	if err != nil || page.Scope.Devices != 3 || len(page.Rows) != 1 || len(page.Observations) != 2 ||
		page.Rows[0].Peer == nil || page.Rows[0].Peer.APKey != peer.APKey || page.Observations[1].DeviceKey != peer.DeviceKey {
		t.Fatalf("unrelated name selected: %+v %v", page, err)
	}
	page, err = r.APPeers(t.Context(), peerQuery(r, 1, "AP-1F-01"))
	if err != nil || len(page.Rows) != 1 || page.Rows[0].Peer != nil || page.Rows[0].Relation != "unverified" ||
		len(page.Observations) != 1 {
		t.Fatalf("unrelated AP inherited the pair: %+v %v", page, err)
	}
}

func TestAPPeersRejectUnprovenRelationships(t *testing.T) {
	t.Parallel()
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	modify := func(from, to string) stationSample {
		s := backup
		s.aps = strings.Replace(s.aps, from, to, 1)
		if s.aps == backup.aps {
			t.Fatalf("missing fixture token %q", from)
		}
		return s
	}
	reused := backup
	reused.reused = true
	late := backup
	late.apDelay = wireless.TunnelWindow + time.Second
	for _, tc := range []struct {
		name    string
		samples []stationSample
	}{
		{"missing", []stationSample{master}},
		{"no AP table", []stationSample{master, {clients: backup.clients}}},
		{"name only", []stationSample{master, modify("SN0001", "SN0099")}},
		{"changed MAC", []stationSample{master, modify("0200-5e20-0010", "0200-5e20-0099")}},
		{"no role", []stationSample{master, modify("Backup type: Backup", "")}},
		{"decode warning", []stationSample{master, modify("number of APs: 2", "number of APs: 3")}},
		{"reused peer", []stationSample{master, reused}},
		{"reused subject", []stationSample{reused, master}},
		{"skew", []stationSample{master, late}},
		{"third claimant", []stationSample{master, backup, master}},
		{"third reused claimant", []stationSample{master, backup, reused}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := stationSamples(t, 0, tc.samples...)
			q := peerQuery(r, 0, "AP-1F-01")
			page, err := r.APPeers(t.Context(), q)
			if err != nil || page.Total != 1 || len(page.Rows) != 1 ||
				page.Scope.Devices != len(tc.samples) || !slices.Contains(page.Gaps, "peer_unverified") {
				t.Fatalf("missing uncertainty: %+v %v", page, err)
			}
			row := page.Rows[0]
			if !row.Included || row.Relation != "unverified" || row.Peer != nil || row.PeerState != "" || row.PeerTunnelRole != "" ||
				len(page.Observations) != 1 || !slices.Equal(row.EvidenceRefs, []string{environment.ObservationID(q.CollectionID, q.DeviceKey, 1)}) {
				t.Fatalf("invented peer: %+v", page)
			}
			q.Offset = 1
			empty, err := r.APPeers(t.Context(), q)
			if err != nil || empty.Total != 1 || len(empty.Rows) != 0 ||
				!slices.Equal(empty.Gaps, page.Gaps) || len(empty.Observations) != len(page.Observations) {
				t.Fatalf("page suppressed uncertainty: %+v %v", empty, err)
			}
		})
	}
}

func TestAPPeersRequireExactSubject(t *testing.T) {
	t.Parallel()
	master, backup := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
	r := stationSamples(t, 0, master, backup)
	q := peerQuery(r, 0, "AP-1F-01")
	for _, invalid := range []Query{
		{DeviceKey: q.DeviceKey, APKey: q.APKey},
		{CollectionID: q.CollectionID, DeviceKey: q.DeviceKey},
		{CollectionID: q.CollectionID, APKey: q.APKey},
		{CollectionID: q.CollectionID, DeviceKey: q.DeviceKey, APKey: q.APKey, RadioID: 1},
		{CollectionID: q.CollectionID, DeviceKey: q.DeviceKey, APKey: q.APKey, APID: 3},
	} {
		if _, err := r.APPeers(t.Context(), invalid); !errors.Is(err, ErrQuery) {
			t.Fatalf("accepted invalid query %+v: %v", invalid, err)
		}
	}
	mismatch := q
	mismatch.APKey = peerQuery(r, 1, "AP-1F-01").APKey
	page, err := r.APPeers(t.Context(), mismatch)
	if err != nil || page.Total != 0 || len(page.Rows) != 0 || len(page.Observations) != 1 ||
		page.Observations[0].DeviceKey != q.DeviceKey || !slices.Contains(page.Gaps, "ap_not_observed") {
		t.Fatalf("cross-device key accepted: %+v %v", page, err)
	}
	master.aps = strings.Replace(master.aps, "AP-2F-01", "AP-1F-01", 1)
	page, err = stationSamples(t, 0, master, backup).APPeers(t.Context(), q)
	if err != nil || page.Total != 0 || len(page.Rows) != 0 || len(page.Observations) != 1 ||
		!slices.Contains(page.Gaps, "incomplete_access_points") {
		t.Fatalf("ambiguous subject selected: %+v %v", page, err)
	}
}

func TestAPPeersHideArbitraryStates(t *testing.T) {
	t.Parallel()
	s := tunnelSample(t, "private-controller")
	const run = "State                         : Run"
	s.aps = strings.Replace(s.aps, run, "State : private-controller", 1)
	r := stationSamples(t, 0, s)
	page, err := r.APPeers(t.Context(), peerQuery(r, 0, "AP-1F-01"))
	if err != nil || len(page.Rows) != 1 || page.Rows[0].State != "unknown" || page.Rows[0].TunnelRole != "unknown" ||
		page.Rows[0].Relation != "unverified" {
		t.Fatalf("undocumented state or role escaped projection: %+v %v", page, err)
	}
	assertProjection(t, page)
}
