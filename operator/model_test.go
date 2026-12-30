package operator

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func radioRequest(t *testing.T) replay.Request {
	t.Helper()
	d := device.Device{ID: "ac1", Platform: h3c.Platform, Mgmt: netip.MustParseAddr("192.0.2.1"), Labels: map[string]string{"password": "should-not-leak"}}
	when := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	c := capture.Capture{Host: d.Mgmt}
	for i, pair := range []struct{ command, file string }{
		{h3c.CommandDot1X, "dot1x.txt"}, {h3c.CommandAccessPoints, "aps.txt"}, {h3c.CommandClients, "clients.txt"}, {h3c.CommandMAC, "mac.txt"},
	} {
		raw, err := os.ReadFile(filepath.Join("..", "vendors", "h3c", "testdata", pair.file))
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Replace(string(raw), "2001:db8::11", "fe80::11%should-not-leak", 1)
		// Session starts must precede this lab's January 2025 capture.
		if pair.command == h3c.CommandDot1X || pair.command == h3c.CommandMAC {
			text = strings.Replace(text, "2026/", "2024/", 1)
		}
		c.Outputs = append(c.Outputs, capture.Output{Command: pair.command, Raw: text, RecordedAt: when.Add(time.Duration(i) * time.Second)})
	}
	dims := []evidence.Dimension{wireless.DimensionClients, wireless.DimensionAccessPoints, wireless.DimensionDot1X, wireless.DimensionMAC}
	r := ops.Receipt(d, h3c.New(h3c.Options{}), dims, c, cache.SourceCollected, nil)
	return replay.Request{Ref: environment.CollectionRef{Environment: "lab", Module: "wireless", ID: "wireless-lab"}, DeviceKey: r.DeviceKey(), Limit: 10, Member: environment.Member{Device: d, Capture: c, Receipt: r}}
}

func TestModelIndependentEvidenceAndPagination(t *testing.T) {
	req := radioRequest(t)
	replaytest.Publish(t, req)
	first := req.Member.Capture.Outputs[0].RecordedAt
	for _, bound := range []bool{false, true} {
		items := Operations()
		if bound {
			items = OperationsForEnvironment("lab", t.TempDir())
		}
		reg, err := op.NewRegistry(items)
		if err != nil {
			t.Fatal(err)
		}
		read := func(table string, offset int) wirelessRow {
			t.Helper()
			args := map[string]any{"collection_id": req.Ref.ID, "device_key": req.DeviceKey, "table": table, "offset": offset, "limit": 1}
			if !bound {
				args["environment"] = "lab"
			}
			doc, err := reg.Call(t.Context(), "wireless.model", args, nil)
			if err != nil {
				t.Fatalf("%s schema: %v", table, err)
			}
			text, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			for _, value := range []string{"alice", "corp-domain", "should-not-leak", "AP-1F-01", "SN0001", "display wlan", "Corp", "Staff", "username", "extra"} {
				if strings.Contains(string(text), value) {
					t.Fatalf("%s disclosed forbidden field %s", table, value)
				}
			}
			var result struct {
				Result struct {
					Rows  []wirelessRow
					Total int
					Next  int `json:"next_offset"`
				}
			}
			if err := json.Unmarshal(text, &result); err != nil || len(result.Result.Rows) != 1 {
				t.Fatalf("%s result %s: %v", table, text, err)
			}
			if table == "clients" && (result.Result.Total != 2 || result.Result.Next != 1-offset) {
				t.Fatalf("pagination: %s", text)
			}
			return result.Result.Rows[0]
		}
		client, auth, ap := read("clients", 0), read("dot1x_sessions", 0), read("aps", 0)
		if client.Source != cache.SourceCollected || client.MAC != auth.MAC || client.APKey == "" || client.APKey != auth.APKey || client.APKey != ap.APKey || client.VLAN != 100 || auth.AuthorizedVLAN != 120 {
			t.Fatalf("association mismatch: %+v %+v %+v", client, auth, ap)
		}
		if auth.ObservationID != environment.ObservationID(req.Ref.ID, req.DeviceKey, 0) || client.ObservationID != environment.ObservationID(req.Ref.ID, req.DeviceKey, 2) || !auth.ObservedAt.Equal(first) || !client.ObservedAt.Equal(first.Add(2*time.Second)) {
			t.Fatal("client and authentication receipts not independent")
		}
		if read("clients", 1).MAC == client.MAC || read("mac_sessions", 0).Authenticator != wireless.AuthMAC || read("radios", 0).RadioID != 1 || read("coverage", 0).Status != evidence.StatusComplete {
			t.Fatal("unexpected model")
		}
	}
}

func TestModelRejectsBadReceipt(t *testing.T) {
	t.Parallel()
	sample := radioRequest(t)
	sample.Table = "clients"
	replaytest.EvidenceFailures(t, sample, wireless.DimensionClients, wirelessModel)
	for _, tc := range []string{"partial", "fallback", "body_count", "conflicting_mac"} {
		req := radioRequest(t)
		req.Table = "clients"
		for i, d := range req.Member.Receipt.Dimensions {
			if d.Dimension != wireless.DimensionClients {
				continue
			}
			switch tc {
			case "partial":
				req.Member.Receipt.Dimensions[i].Status = evidence.StatusPartial
			case "fallback":
				req.Member.Receipt.Dimensions[i].Source = cache.SourceFallback
				d.Commands[0].Source = cache.SourceFallback
			case "body_count", "conflicting_mac":
				o := &req.Member.Capture.Outputs[2]
				if tc == "body_count" {
					o.Raw = strings.Replace(o.Raw, "clients: 2", "clients: 40", 1)
				} else {
					o.Raw = strings.Replace(o.Raw, "0600-5e10-0002", "0200-5e10-0001", 1)
				}
				d.Commands[0].Digest = o.Digest()
			}
			break
		}
		got, err := wirelessModel(t.Context(), req)
		if err != nil || len(got.Rows) != 0 || len(got.Gaps) == 0 {
			t.Errorf("%s became positive evidence: %+v, %v", tc, got, err)
		}
	}
}

func TestModelDiscoveryAndScope(t *testing.T) {
	req := radioRequest(t)
	replaytest.Publish(t, req)
	reg, err := op.NewRegistry(OperationsForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	replaytest.Access(t, reg, "wireless", "read")
	replaytest.Isolation(t, reg, req)
	args := replaytest.Discover(t, reg, req, "should-not-leak")
	args["limit"] = 1
	response, err := reg.Call(t.Context(), "wireless.model", args, nil)
	if err != nil || response["status"] != "ok" {
		t.Fatalf("discovered model: %v %v", response, err)
	}
	t.Logf("collection_id=%s device_key=%s observation_id=%s", req.Ref.ID, req.DeviceKey, environment.ObservationID(req.Ref.ID, req.DeviceKey, 2))
	args["environment"] = "foreign"
	unbound, err := op.NewRegistry(Operations())
	if err != nil {
		t.Fatal(err)
	}
	if doc, err := unbound.Call(t.Context(), "wireless.model", args, nil); err != nil || doc["status"] != "partial" {
		t.Fatalf("unexpected foreign query: %v, %v", doc, err)
	}
}

func TestModelCoverageDoesNotInventAbsence(t *testing.T) {
	t.Parallel()
	req := radioRequest(t)
	req.Table = "coverage"
	for i, d := range req.Member.Receipt.Dimensions {
		if d.Dimension == wireless.DimensionDot1X {
			req.Member.Receipt.Dimensions[i].Status = evidence.StatusPartial
		}
	}
	got, err := wirelessModel(t.Context(), req)
	if err != nil || len(got.Rows) != 8 || got.Rows[1].Status != evidence.StatusPartial || got.Rows[1].Facts != nil || len(got.Gaps) != 5 {
		t.Fatal(got, err)
	}
	req.Table = "clients"
	got, err = wirelessModel(t.Context(), req)
	if err != nil || len(got.Rows) != 2 || len(got.Gaps) != 0 {
		t.Fatal("unrelated dimension discarded", got, err)
	}
}

func TestModelPreservesCountDriftWarning(t *testing.T) {
	t.Parallel()
	req := radioRequest(t)
	req.Table = "clients"
	o := &req.Member.Capture.Outputs[2]
	o.Raw = strings.Replace(o.Raw, "clients: 2", "clients: 4", 1)
	for _, d := range req.Member.Receipt.Dimensions {
		if d.Dimension == wireless.DimensionClients {
			d.Commands[0].Digest = o.Digest()
		}
	}
	page, err := wirelessModel(t.Context(), req)
	if err != nil || len(page.Rows) != 2 || len(page.Gaps) != 1 || page.Gaps[0] != "decode_warning" {
		t.Fatal(page, err)
	}
}

func TestModelRejectsAmbiguousRadio(t *testing.T) {
	t.Parallel()
	req := radioRequest(t)
	req.Table = "radios"
	o := &req.Member.Capture.Outputs[1]
	o.Raw = strings.Replace(o.Raw, "Radio 2:", "Radio 1:", 1)
	for _, d := range req.Member.Receipt.Dimensions {
		if d.Dimension == wireless.DimensionAccessPoints {
			d.Commands[0].Digest = o.Digest()
		}
	}
	page, err := wirelessModel(t.Context(), req)
	if err != nil || len(page.Rows) != 0 || len(page.Gaps) != 1 || page.Gaps[0] != "ambiguous_identity" {
		t.Fatalf("duplicate radio returned: %+v, %v", page, err)
	}
}

func TestReproject(t *testing.T) {
	replaytest.Reproject(t, radioRequest(t), OperationsForEnvironment("lab", t.TempDir()), "should-not-leak")
}

func TestReprojectAPStateDoesNotDiscloseControllerText(t *testing.T) {
	req := radioRequest(t)
	out := &req.Member.Capture.Outputs[1]
	out.Raw = strings.Replace(out.Raw, ": Run", ": PRIVATE_STATE", 1)
	for i := range req.Member.Receipt.Dimensions {
		d := &req.Member.Receipt.Dimensions[i]
		if d.Dimension == wireless.DimensionAccessPoints {
			d.Commands[0].Digest = out.Digest()
		}
	}
	replaytest.Publish(t, req)
	registry, err := op.NewRegistry(OperationsForEnvironment(req.Ref.Environment, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"collection_id": req.Ref.ID, "device_key": req.DeviceKey, "table": "aps"}
	for _, tc := range []struct{ id, field string }{{"wireless.model", "ap_state"}, {"wireless.reproject", "state"}} {
		doc, err := registry.Call(t.Context(), tc.id, args, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(doc)
		if err != nil || doc["status"] != "partial" || !strings.Contains(string(body), "ap_state_unknown") || strings.Contains(string(body), "PRIVATE_STATE") || !strings.Contains(string(body), `"`+tc.field+`":"unknown"`) || !strings.Contains(string(body), `"`+tc.field+`":"Idle"`) {
			t.Fatalf("%s exposed an unverified state or dropped a valid AP", tc.id)
		}
	}
}

func fullRequest(t *testing.T) replay.Request {
	t.Helper()
	req := radioRequest(t)
	v := h3c.New(h3c.Options{})
	all := wireless.Dimensions()
	for i, file := range []string{"bss.txt", "conflicts.txt", "blocked.txt", "config.txt"} {
		body, err := os.ReadFile(filepath.Join("..", "vendors", "h3c", "testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		req.Member.Capture.Outputs = append(req.Member.Capture.Outputs, capture.Output{Command: v.CollectCommands(all[4+i])[0], Raw: string(body), RecordedAt: req.Member.Capture.Outputs[2].RecordedAt.Add(time.Duration(i+2) * time.Second)})
	}
	req.Member.Receipt = ops.Receipt(req.Member.Device, v, all, req.Member.Capture, cache.SourceCollected, nil)
	return req
}

func TestExtendedTablesAreTypedAndPrivate(t *testing.T) {
	t.Parallel()
	req := fullRequest(t)
	for _, table := range []string{"coverage", "bss", "ip_conflicts", "blocked_macs", "configuration"} {
		req.Table = table
		got, err := wirelessModel(t.Context(), req)
		if err != nil || len(got.Gaps) > 0 || len(got.Evidence) == 0 {
			t.Fatalf("%s: gaps %v, err %v", table, got.Gaps, err)
		}
		if table == "coverage" && len(got.Rows) != 8 || table == "configuration" && (len(got.Rows) != 1 || got.Rows[0].Templates == nil) {
			t.Fatalf("%s: %+v", table, got.Rows)
		}
		body, err := json.Marshal(got.Rows)
		if err != nil {
			t.Fatal(err)
		}
		for _, private := range []string{"display ", "Corp", "Staff", "AP-1F-01", "radius", "portal", "should-not-leak"} {
			if strings.Contains(string(body), private) {
				t.Fatalf("%s: private value %q", table, private)
			}
		}
	}
}
