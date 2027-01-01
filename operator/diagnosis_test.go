package operator

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestStationDiagnosisExcludesUncorroboratedTables(t *testing.T) {
	t.Parallel()
	for _, tc := range []string{"duplicate", "reused", "unreported", "stale", "digest"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			req := radioRequest(t)
			m := &req.Member
			profile, ok := controller.Lookup(m.Device.Platform)
			if !ok {
				t.Fatal("unknown profile")
			}
			at := m.Capture.Outputs[2].RecordedAt
			c := verifiedCapture(m, profile, req.Ref.ID, at)
			if len(c.Outputs) != 4 {
				t.Fatal("verified tables dropped")
			}
			for i := range m.Receipt.Dimensions {
				d := &m.Receipt.Dimensions[i]
				if d.Dimension != wireless.DimensionDot1X {
					continue
				}
				switch tc {
				case "duplicate":
					m.Capture.Outputs = append(m.Capture.Outputs, m.Capture.Outputs[0])
				case "reused":
					d.Source, d.Commands[0].Source = cache.SourceReused, cache.SourceReused
				case "unreported":
					d.Status = evidence.StatusNotRequested
				case "stale":
					old := at.Add(-time.Hour)
					d.ObservedAt, d.Commands[0].ObservedAt, m.Capture.Outputs[0].RecordedAt = old, old, old
				case "digest":
					m.Capture.Outputs[0].Raw += "changed"
				}
			}
			c = verifiedCapture(m, profile, req.Ref.ID, at)
			if _, ok := c.Output(h3c.CommandDot1X); ok || len(c.Outputs) != 3 {
				t.Fatal("unverified table retained or unrelated evidence lost")
			}
		})
	}
}

func TestDiagnosePartialFieldsAndIndependentWitnesses(t *testing.T) {
	for _, tc := range []string{"unknown_radio", "unrelated_failure"} {
		t.Run(tc, func(t *testing.T) {
			req := fullRequest(t)
			m := &req.Member
			if tc == "unknown_radio" {
				o := &m.Capture.Outputs[1]
				o.Raw = strings.Replace(o.Raw, "State                     : Up", "State                     : Unknown", 1)
				m.Receipt = ops.Receipt(m.Device, h3c.New(h3c.Options{}), wireless.Dimensions(), m.Capture, cache.SourceCollected, nil)
			} else {
				m.Receipt.Failure = failure.CodeTimeout
				for i, d := range m.Receipt.Dimensions {
					if d.Dimension == wireless.DimensionBlocked {
						m.Receipt.Dimensions[i].Status = evidence.StatusFailed
					}
				}
			}
			const mac = "02:00:5e:10:00:01"
			m.Locations = []environment.Location{{DeviceKey: req.DeviceKey, ObservationID: environment.ObservationID(req.Ref.ID, req.DeviceKey, 2), Subject: mac, Kind: "wireless_association", Location: "AP-1F-01", ObservedAt: m.Capture.Outputs[2].RecordedAt}}
			root := replaytest.Publish(t, req)
			path, err := environment.Path(root, req.Ref.Environment)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := DiagnoseStation(t.Context(), AssociationRequest{DBPath: path, CollectionID: req.Ref.ID, Subject: mac})
			want := "evidence_partial"
			if tc == "unrelated_failure" {
				want = "member_incomplete"
			}
			if err != nil || doc.Complete || len(doc.Reports) != 1 || !slices.Contains(doc.Reasons, want) {
				t.Fatalf("reports %d complete %t reasons %v: %v", len(doc.Reports), doc.Complete, doc.Reasons, err)
			}
		})
	}
}

func TestStationLocationAndDiagnosticCoverage(t *testing.T) {
	const mac = "02:00:5e:10:00:01"
	for _, tc := range []string{"confirmed", "no_signal", "usage_unknown", "no_radio", "reused_peer", "peer_mismatch", "peer_stale", "drift"} {
		t.Run(tc, func(t *testing.T) {
			req := fullRequest(t)
			r := &req.Member
			aps, clients := &r.Capture.Outputs[1], &r.Capture.Outputs[2]
			switch tc {
			case "no_signal":
				clients.Raw = strings.Replace(clients.Raw, "RSSI                              : 42", "RSSI                              : N/A", 1)
			case "usage_unknown":
				aps.Raw = strings.Replace(aps.Raw, "Channel usage(%)          : 82", "Channel usage(%)          : N/A", 1)
			case "no_radio":
				aps.Raw = strings.Replace(aps.Raw, "Radio 1:", "Radio 7:", 1)
			case "drift":
				clients.Raw = strings.Replace(clients.Raw, "clients: 2", "clients: 3", 1)
			}
			v := h3c.New(h3c.Options{})
			r.Receipt = ops.Receipt(r.Device, v, wireless.Dimensions(), r.Capture, cache.SourceCollected, nil)
			r.Locations = []environment.Location{{DeviceKey: req.DeviceKey, ObservationID: environment.ObservationID(req.Ref.ID, req.DeviceKey, 2), Subject: mac, Kind: "wireless_association", Location: "AP-1F-01", ObservedAt: clients.RecordedAt}}
			root := replaytest.Publish(t, req)
			if tc == "reused_peer" || tc == "peer_mismatch" || tc == "peer_stale" {
				// The producer does not derive a new location from reused or rejected command evidence.
				p := fullRequest(t).Member
				p.Device.ID = "ac2"
				p.Device.Mgmt = netip.MustParseAddr("192.0.2.2")
				p.Capture.Host = p.Device.Mgmt
				source := cache.SourceReused
				if tc == "peer_mismatch" {
					source = cache.SourceCollected
					p.Capture.Outputs[2].Identity = cache.IdentityMismatch
				}
				if tc == "peer_stale" {
					source = cache.SourceCollected
					p.Capture.Outputs[2].RecordedAt = clients.RecordedAt.Add(-time.Hour)
				}
				p.Receipt = ops.Receipt(p.Device, v, wireless.Dimensions(), p.Capture, source, nil)
				req.Ref.ID = "two-peers"
				r.Locations[0].ObservationID = environment.ObservationID(req.Ref.ID, req.DeviceKey, 2)
				batch := environment.Collection{ID: req.Ref.ID, Module: "wireless", Started: r.Capture.Outputs[0].RecordedAt, Finished: r.Capture.Outputs[7].RecordedAt, Devices: []environment.Member{*r, p}}
				if err := environment.Publish(t.Context(), root, req.Ref.Environment, batch); err != nil {
					t.Fatal(err)
				}
			}
			path, err := environment.Path(root, req.Ref.Environment)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := DiagnoseStation(t.Context(), AssociationRequest{DBPath: path, CollectionID: req.Ref.ID, Subject: mac})
			if err != nil {
				t.Fatal(err)
			}
			wantLocation := tc != "peer_mismatch" && tc != "reused_peer" && tc != "peer_stale" && tc != "drift"
			if len(doc.Reports) != 1 || doc.Complete != (tc == "confirmed") || doc.AssociationVerified != wantLocation ||
				(len(doc.Reasons) == 0) != doc.Complete {
				t.Fatalf("reports=%d complete=%t location=%t reasons=%v", len(doc.Reports), doc.Complete, doc.AssociationVerified, doc.Reasons)
			}
		})
	}
}

func TestStationDiagnosisRetainsVerifiedTunnelSources(t *testing.T) {
	t.Parallel()
	const mac = "02:00:5e:10:00:01"
	const ip = "192.0.2.10"
	for _, tc := range []struct {
		name, first, second string
		missing             bool
	}{
		{"AC2 primary", "Backup", "Master", false},
		{"AC1 primary", "Master", "Backup", false},
		{"both primary", "Master", "Master", false},
		{"unobserved controller", "Backup", "Master", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := fullRequest(t)
			a, b := req.Member, fullRequest(t).Member
			b.Device.ID, b.Device.Mgmt = "ac2", netip.MustParseAddr("192.0.2.2")
			b.Capture.Host = b.Device.Mgmt
			for m, label := range map[*environment.Member]string{&a: tc.first, &b: tc.second} {
				const run = "State                         : Run"
				ap := &m.Capture.Outputs[1]
				ap.Raw = strings.Replace(ap.Raw, run, run+"\nBackup type: "+label, 1)
				m.Receipt = ops.Receipt(m.Device, h3c.New(h3c.Options{}), wireless.Dimensions(), m.Capture, cache.SourceCollected, nil)
				key := m.Receipt.DeviceKey()
				for _, subject := range []string{mac, ip} {
					m.Locations = append(m.Locations, environment.Location{DeviceKey: key, ObservationID: environment.ObservationID(req.Ref.ID, key, 2), Subject: subject, Kind: "wireless_association", Location: "AP-1F-01", ObservedAt: m.Capture.Outputs[2].RecordedAt})
				}
			}
			root := t.TempDir()
			batch := environment.Collection{ID: req.Ref.ID, Module: "wireless", Started: a.Capture.Outputs[0].RecordedAt, Finished: a.Capture.Outputs[7].RecordedAt, Devices: []environment.Member{a, b}}
			if err := environment.Publish(t.Context(), root, req.Ref.Environment, batch); err != nil {
				t.Fatal(err)
			}
			path, err := environment.Path(root, req.Ref.Environment)
			if err != nil {
				t.Fatal(err)
			}
			expected := map[string]bool{a.Receipt.DeviceKey(): true, b.Receipt.DeviceKey(): true}
			if tc.missing {
				expected["third"] = true
			}
			primary := a.Receipt.DeviceKey()
			if tc.first == "Backup" {
				primary = b.Receipt.DeviceKey()
			}
			paired := !tc.missing && tc.first != tc.second
			for _, subject := range []string{mac, ip} {
				doc, err := DiagnoseStation(t.Context(), AssociationRequest{
					DBPath: path, CollectionID: req.Ref.ID, Subject: subject, Scope: wireless.ClientScope{Expected: expected},
				})
				raw, readErr := ReadAssociations(t.Context(), AssociationRequest{DBPath: path, CollectionID: req.Ref.ID, Subject: subject})
				if readErr != nil || len(raw.Candidates) != 2 {
					t.Fatal("raw location evidence", raw, readErr)
				}
				wantClaims, wantRefs := 2, 0
				if paired {
					wantClaims, wantRefs = 1, 4
				}
				if err != nil || len(doc.Associations.Candidates) != wantClaims || len(doc.TunnelEvidence) != wantRefs || doc.AssociationVerified != paired || (len(doc.Reports) == 1) != doc.AssociationVerified {
					t.Fatalf("claims=%d verified=%t reasons=%v err=%v", len(doc.Associations.Candidates), doc.AssociationVerified, doc.Reasons, err)
				}
				if paired && doc.Associations.Candidates[0].DeviceKey != primary {
					t.Fatal("selected the backup AC")
				}
				if tc.missing && !slices.Contains(doc.Reasons, "incomplete_controller_scope") {
					t.Fatalf("missing controller ignored: %v", doc.Reasons)
				}
			}
		})
	}
}
