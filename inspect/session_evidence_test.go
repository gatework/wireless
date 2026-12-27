package inspect

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
	"github.com/gatework/wireless/vendors/h3c"
)

const authStation = "0200-5e10-0001"

func sessionFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../vendors/h3c/testdata/" + name + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func sessionReader(t *testing.T, stations, dot1x string, skew time.Duration) *Reader {
	t.Helper()
	root := t.TempDir()
	at := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	d := device.Device{ID: "private-controller", Platform: h3c.Platform, Mgmt: netip.MustParseAddr("192.0.2.1")}
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
		{Command: h3c.CommandDot1X, Raw: dot1x, RecordedAt: at.Add(skew)},
		{Command: h3c.CommandMAC, Raw: sessionFixture(t, "mac"), RecordedAt: at.Add(skew)},
		{Command: h3c.CommandAccessPoints, Raw: sessionFixture(t, "aps"), RecordedAt: at.Add(skew)},
	}}
	dims := []evidence.Dimension{wireless.DimensionDot1X, wireless.DimensionMAC, aps}
	if stations != "" {
		dims = append(dims, clients)
		c.Outputs = append(c.Outputs, capture.Output{Command: h3c.CommandClients, Raw: stations, RecordedAt: at})
	}
	receipt := ops.Receipt(d, h3c.New(h3c.Options{Location: time.UTC}), dims, c, cache.SourceCollected, nil)
	batch := environment.Collection{Module: "wireless", ID: "auth", Started: at, Finished: at.Add(skew),
		Devices: []environment.Member{{Device: d, Capture: c, Receipt: receipt}}}
	if err := environment.Publish(t.Context(), root, "lab", batch); err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	return &Reader{Path: path, Environment: "lab", Location: time.UTC, Models: diagnose.DefaultOptions(), Devices: []device.Device{d}}
}

func assertProjection(t *testing.T, page any) {
	t.Helper()
	encoded, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"private-controller", "alice", "Corp", "corp-domain", "AP-1F-01", "SN0001", "User soft reboot", "Intra-AC roam", "EAP"} {
		if strings.Contains(string(encoded), token) {
			t.Errorf("projection exposed %q", token)
		}
	}
}

func TestAuthSessionAssociationEvidence(t *testing.T) {
	t.Parallel()
	stations := sessionFixture(t, "clients")
	auth := sessionFixture(t, "dot1x")
	for _, tc := range []struct {
		name, clients, dot1x string
		skew                 time.Duration
		status, reason       string
		aligned              *bool
	}{
		{"inclusive", stations, auth, 30 * time.Minute, "unique", "", new(true)},
		{"older", stations, auth, 31 * time.Minute, "unverified", "observation_time_mismatch", new(false)},
		{"missing", "", auth, 0, "unverified", "client_evidence_unavailable", nil},
		{"wrong_ap", stations, strings.ReplaceAll(auth, "AP-1F-01", "AP-1F-02"), 0, "conflict", "association_conflict", new(true)},
		{"not_associated", strings.ReplaceAll(stations, authStation, "0200-5e10-0021"), auth, 0, "absent", "association_unobserved", new(true)},
		{"duplicate", strings.ReplaceAll(stations, "0600-5e10-0002", authStation), auth, 0, "ambiguous", "ambiguous_association", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := sessionReader(t, tc.clients, tc.dot1x, tc.skew)
			p, err := r.Sessions(t.Context(), Query{CollectionID: "auth", Target: authStation})
			if err != nil || len(p.Rows) != 1 {
				t.Fatal(err, p)
			}
			assertProjection(t, p)
			a := p.Rows[0]
			if a.SessionStatus != tc.status || a.AssociationReason != tc.reason || a.ObservedAt.IsZero() || a.OnlineSince == nil || !a.OnlineSince.Before(a.ObservedAt) {
				t.Fatalf("invalid evidence %+v", a)
			}
			if (tc.aligned == nil) != (a.AssociationTimeVerified == nil) || tc.aligned != nil && *tc.aligned != *a.AssociationTimeVerified {
				t.Fatalf("invalid association time check %+v", a)
			}
			if (len(a.EvidenceRefs) == 2) != (tc.aligned != nil) {
				t.Fatalf("invalid evidence references %+v", a)
			}
		})
	}
}

func TestDiagnosisUsesOnlySupportingObservations(t *testing.T) {
	t.Parallel()
	stations := sessionFixture(t, "clients")
	auth := strings.ReplaceAll(sessionFixture(t, "dot1x"), "2026/11/13 11:13:37", "N/A")
	r := sessionReader(t, stations, auth, 0)
	q := Query{CollectionID: "auth", Target: authStation}
	sessions, err := r.Sessions(t.Context(), q)
	if err != nil || len(sessions.Rows) != 1 || sessions.Rows[0].OnlineSince != nil {
		t.Fatal(err, sessions)
	}
	p, err := r.Diagnose(t.Context(), q)
	if err != nil || len(p.Rows) != 1 || !p.Rows[0].Unique || p.Rows[0].SessionStatus != "unique" {
		t.Fatal(err, p)
	}
	assertProjection(t, p)
	obs := map[evidence.Dimension]string{}
	for _, o := range p.Observations {
		obs[o.Dimension] = o.ID
	}
	codes := map[string]Symptom{}
	for _, f := range p.Rows[0].Findings {
		codes[f.Code] = f
		if f.SuggestedOperation == "" || f.MissingEvidence == nil || !slices.Contains(f.EvidenceRefs, obs[clients]) {
			t.Fatalf("incomplete symptom %+v", f)
		}
	}
	vlan := codes["vlan_mismatch"]
	if !slices.Equal(vlan.EvidenceRefs, []string{obs[clients], obs[wireless.DimensionDot1X]}) || vlan.PossibleCause != "authorization_vlan_mismatch" || vlan.SuggestedOperation != "wireless.auth.sessions" {
		t.Fatal(vlan)
	}
	if f := codes["quality"]; !slices.Equal(f.EvidenceRefs, []string{obs[clients], obs[aps]}) || f.SuggestedOperation != "wireless.radio.list" {
		t.Fatal(f)
	}
	if slices.Contains(p.Rows[0].EvidenceRefs, obs[wireless.DimensionMAC]) {
		t.Fatal("diagnosis included unrelated MAC authentication")
	}
}

func TestDiagnosisWithholdsVLANAcrossEvidenceGaps(t *testing.T) {
	t.Parallel()
	auth := sessionFixture(t, "dot1x")
	for _, tc := range []struct {
		auth           string
		skew           time.Duration
		status, reason string
	}{
		{auth, 31 * time.Minute, "unverified", "observation_time_mismatch"},
		{strings.ReplaceAll(auth, "AP-1F-01", "AP-1F-02"), 0, "conflict", "association_conflict"},
	} {
		r := sessionReader(t, sessionFixture(t, "clients"), tc.auth, tc.skew)
		p, err := r.Diagnose(t.Context(), Query{CollectionID: "auth", Target: authStation})
		if err != nil || len(p.Rows) != 1 || !p.Rows[0].Unique || p.Rows[0].SessionStatus != tc.status || !slices.Contains(p.Rows[0].MissingEvidence, tc.reason) {
			t.Fatal(err, p)
		}
		var found bool
		for _, f := range p.Rows[0].Findings {
			switch f.Code {
			case "vlan_mismatch", "vlan_override", "no_session":
				t.Fatalf("unsupported symptom %+v", f)
			case "unverified_session":
				found = slices.Contains(f.MissingEvidence, tc.reason)
				if tc.skew > 0 && !slices.Equal(f.EvidenceRefs, p.Rows[0].Association.EvidenceRefs) {
					t.Fatal("stale evidence in symptom", f)
				}
			}
		}
		if !found {
			t.Fatal(p)
		}
	}
}

func TestAPCountsSkipStaleIdentity(t *testing.T) {
	t.Parallel()
	old := strings.ReplaceAll(sessionFixture(t, "clients"), "AP ID                             : 3", "AP ID                             : 33")
	r := sessionReader(t, old, sessionFixture(t, "dot1x"), 31*time.Minute)
	p, err := r.AccessPoints(t.Context(), Query{CollectionID: "auth"})
	if err != nil || len(p.Rows) == 0 || !slices.Contains(p.Gaps, "observation_time_mismatch") || slices.Contains(p.Gaps, "ambiguous_ap") {
		t.Fatal(err, p)
	}
	for _, ap := range p.Rows {
		if ap.Clients != nil || len(ap.EvidenceRefs) != 1 {
			t.Fatal(ap)
		}
	}
}
