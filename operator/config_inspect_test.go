package operator

import (
	"encoding/json"
	"flag"
	"maps"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/inspection"
	"github.com/gatework/wireless/vendors/h3c"
)

var updateConfigExamples = flag.Bool("update-config-examples", false, "refresh synthetic configuration examples")

const configOverrides = `wlan ap-group default-group
 ap AP-1F-01
 ap AP-2F-01
 radio 5g
  channel band-width 40
#
wlan ap AP-1F-01 model WA6330
 radio 1
  channel 44
  service-template corp vlan 123
#
`

func configInspection(t *testing.T, skew time.Duration) (map[string]map[string]any, map[string]any) {
	t.Helper()
	req, root := lab(t)
	m := req.Member
	start := m.Capture.Outputs[0].RecordedAt
	for i, pair := range []struct{ command, file string }{
		{h3c.CommandBSS, "bss"}, {h3c.CommandConfiguration, "config"},
	} {
		raw, err := os.ReadFile("../vendors/h3c/testdata/" + pair.file + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		at := start.Add(time.Duration(i+4) * time.Second)
		body := string(raw)
		if pair.command == h3c.CommandConfiguration {
			at = at.Add(skew)
			body = strings.Replace(body, "\nreturn\n", "\n"+configOverrides+"return\n", 1)
		}
		m.Capture.Outputs = append(m.Capture.Outputs, capture.Output{Command: pair.command, Raw: body, RecordedAt: at})
	}
	dims := []evidence.Dimension{wireless.DimensionClients, wireless.DimensionAccessPoints, wireless.DimensionDot1X, wireless.DimensionMAC, wireless.DimensionBSS, wireless.DimensionConfiguration}
	m.Receipt = ops.Receipt(m.Device, h3c.New(h3c.Options{}), dims, m.Capture, cache.SourceCollected, nil)
	batch := environment.Collection{Module: "wireless", ID: "wireless-synthetic", Devices: []environment.Member{m}, Started: start, Finished: m.Capture.Outputs[len(m.Capture.Outputs)-1].RecordedAt}
	if err := environment.Publish(t.Context(), root, "lab", batch); err != nil {
		t.Fatal(err)
	}
	reg, err := op.NewRegistry(OperationsForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	ctx := (op.Operation{}).WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool { return module == "wireless" && d.ID == "ac1" })
	docs := map[string]map[string]any{}
	pairs := map[string]any{}
	for _, spec := range inspection.Specs() {
		name := spec.Name
		if name == "risk.compare" || name == "assessment.list" {
			continue
		}
		args := map[string]any{"collection_id": batch.ID, "device_key": req.DeviceKey}
		switch name {
		case "coverage":
			delete(args, "collection_id")
		case "redundancy":
			delete(args, "device_key")
		case "collection.resolve":
			delete(args, "collection_id")
			args["operation"] = "ap.list"
		case "controller.list":
			delete(args, "collection_id")
			args["mgmt_ip"] = "192.0.2.1"
		case "client.list", "client.associations", "client.diagnose":
			args["target"] = "192.0.2.10"
		case "auth.sessions":
			args["target"] = "02:00:5e:10:00:01"
		case "ap.list":
			args["ap_id"] = 3
			args["inventory_only"] = true
		case "risk.summary", "risk.list":
			args["rule"] = "wireless.radio_busy"
		case "ap.peers", "ap.get":
			args["ap_key"] = APKey(req.DeviceKey, "AP-1F-01")
		case "radio.check", "radio.list", "bss.list":
			args["ap_key"], args["radio_id"] = APKey(req.DeviceKey, "AP-1F-01"), 1
		case "service.check":
			args["target"] = "02:00:5e:20:00:11"
		}
		doc := callRead(ctx, t, reg, name, args)
		if name == "ap.check" {
			one := maps.Clone(args)
			one["ap_key"] = APKey(req.DeviceKey, "AP-1F-01")
			action := callRead(ctx, t, reg, name, one)["next_actions"].([]inspect.NextAction)
			if skew == 0 {
				if len(action) != 1 || action[0].Operation != "wireless.radio.check" ||
					action[0].Arguments.CollectionID != batch.ID || action[0].Arguments.DeviceKey != req.DeviceKey ||
					action[0].Arguments.APKey != one["ap_key"] {
					t.Fatalf("lost scoped radio follow-up %v", action)
				}
			} else if len(action) != 0 {
				t.Fatalf("stale AP match suggested %v", action)
			}
		}
		docs[name] = doc
		encoded, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		for _, token := range []string{"SECRET", "portal.example", "198.51.100.5", "default-group", "WA6330", "corp", "AP-2F-01", "display current-configuration"} {
			if strings.Contains(string(encoded), token) {
				t.Fatalf("%s exposed %q", name, token)
			}
		}
		recordExchange(pairs, name, args, doc)
	}
	return docs, pairs
}

func recordExchange(pairs map[string]any, name string, args, doc map[string]any) {
	doc["request_id"] = "7CGWCYXDDLUWMOZZJG2LQNKV46" // Deterministic example across replays.
	id := "wireless." + name
	params := map[string]any{"name": strings.ReplaceAll(id, ".", "_"), "arguments": args}
	pairs[id] = map[string]any{"request": map[string]any{"method": "tools/call", "params": params, "jsonrpc": "2.0", "id": 1}, "structuredContent": doc}
}

func TestConfigInspection(t *testing.T) {
	docs, pairs := configInspection(t, 0)
	aps := docs["config.aps"]["result"].(inspect.Page[inspect.ConfiguredAP])
	if aps.Total != 2 || !aps.Rows[0].Declared || aps.Rows[1].Declared || aps.Rows[0].GroupKey == "" || aps.Rows[0].GroupKey != aps.Rows[1].GroupKey {
		t.Fatal(aps)
	}
	deployed := docs["ap.check"]["result"].(inspect.Page[inspect.APDeployment])
	if deployed.Total != 2 || deployed.Rows[0].Presence != "both" || deployed.Rows[0].CAPWAP != "Run" || deployed.Rows[0].Object.APKey != aps.Rows[0].Object.APKey || deployed.Rows[1].CAPWAP != "Idle" {
		t.Fatal(deployed)
	}
	services := docs["config.services"]["result"].(inspect.Page[inspect.ConfiguredService])
	if services.Total != 3 || services.Rows[0].Facts.AuthStatus != "configured" {
		t.Fatal(services)
	}
	radio := docs["radio.check"]["result"].(inspect.Page[inspect.CheckedRadio])
	if radio.Total != 1 || len(radio.Gaps) > 0 {
		t.Fatal(radio)
	}
	rd := radio.Rows[0]
	if rd.Observed.Object.APKey != aps.Rows[0].Object.APKey || rd.Configured.Sources["bandwidth"] != "group_band" || rd.Configured.Sources["channel"] != "ap" || rd.Checks[1].Verdict != "match" || rd.Checks[2].Verdict != "mismatch" {
		t.Fatal(rd)
	}
	service := docs["service.check"]["result"].(inspect.Page[inspect.CheckedService])
	if service.Total != 1 || len(service.Gaps) > 0 {
		t.Fatal(service)
	}
	bss := service.Rows[0]
	if bss.ServiceKey != services.Rows[0].Object.ObjectKey || bss.ServiceKey == "" || bss.Checks[2].Verdict != "mismatch" || bss.Checks[2].Source != "ap_radio" {
		t.Fatal(bss)
	}
	for op, next := range map[string]string{"radio.list": "wireless.radio.check", "bss.list": "wireless.service.check"} {
		links := docs[op]["next_actions"].([]inspect.NextAction)
		if len(links) != 1 || links[0].Operation != next || links[0].Arguments.CollectionID != "wireless-synthetic" {
			t.Fatal(links)
		}
	}
	checkConfigExamples(t, pairs)
}

func checkConfigExamples(t *testing.T, pairs map[string]any) {
	t.Helper()
	const path = "../docs/inspect-mcp.json"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]any
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	if !*updateConfigExamples {
		for k, v := range pairs {
			want, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			var canonical any
			if err := json.Unmarshal(want, &canonical); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(all[k], canonical) {
				t.Errorf("%s example drifted, review and run make inspect-examples", k)
			}
		}
		return
	}
	maps.Copy(all, pairs)
	data, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestConfigInspectionSkew(t *testing.T) {
	docs, _ := configInspection(t, time.Hour)
	ap := docs["ap.check"]["result"].(inspect.Page[inspect.APDeployment]).Rows[0]
	if docs["ap.check"]["status"] != "partial" || ap.Presence != "unknown" || ap.CAPWAP != "Run" || ap.Checks[0].Verdict != "unknown" {
		t.Fatal(ap)
	}
	rd := docs["radio.check"]["result"].(inspect.Page[inspect.CheckedRadio]).Rows[0]
	bss := docs["service.check"]["result"].(inspect.Page[inspect.CheckedService]).Rows[0]
	if docs["radio.check"]["status"] != "partial" || rd.Observed.Channel == nil || rd.Checks[1].Verdict != "unknown" || len(rd.EvidenceRefs) != 1 || rd.Configured.Issue != "observation_time_mismatch" {
		t.Fatal(rd)
	}
	if docs["service.check"]["status"] != "partial" || bss.VLAN == nil || bss.Checks[2].Verdict != "unknown" || bss.ServiceKey != "" || len(bss.EvidenceRefs) != 1 {
		t.Fatal(bss)
	}
}
