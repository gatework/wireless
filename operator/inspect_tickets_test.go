package operator

import (
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/wireless/inspect"
)

// Replay as a site reader. The ticket supplies an AP number or a station
// address; all other identifiers must come from the previous tool response.
func TestInspectionTickets(t *testing.T) {
	req, _ := lab(t)
	reg, err := op.NewRegistry(OperationsForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	ctx := (op.Operation{}).WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool { return module == "wireless" && d.ID == "ac1" })
	read := func(t *testing.T, name string, args map[string]any) map[string]any {
		t.Helper()
		return callRead(ctx, t, reg, name, args)
	}
	t.Run("AP location in two calls", func(t *testing.T) {
		b := read(t, "collection.resolve", map[string]any{"operation": "ap.list"})["result"].(inspect.Page[inspect.CollectionChoice])
		if b.Total != 1 || !b.Rows[0].Recommended || b.Scope.Devices != 1 || b.Rows[0].CollectionID != req.Ref.ID {
			t.Fatal(b)
		}
		doc := read(t, "ap.list", map[string]any{"collection_id": b.Rows[0].CollectionID, "ap_id": 3, "inventory_only": true})
		p := doc["result"].(inspect.Page[inspect.AccessPoint])
		if p.Total != 1 || p.Unique == nil || !*p.Unique || len(p.Observations) != 1 || p.Rows[0].Object.DeviceKey != req.DeviceKey || p.Rows[0].Object.APKey != APKey(req.DeviceKey, "AP-1F-01") {
			t.Fatal(p)
		}
		next := doc["next_actions"].([]inspect.NextAction)
		if len(next) != 1 || next[0].Arguments.APKey != p.Rows[0].Object.APKey || next[0].Arguments.CollectionID != b.Rows[0].CollectionID {
			t.Fatal(next)
		}
	})
	t.Run("management address outside the grant", func(t *testing.T) {
		p := read(t, "controller.list", map[string]any{"mgmt_ip": "192.0.2.2"})["result"].(inspect.Page[inspect.Controller])
		if p.Total != 0 || p.Scope.Devices != 0 || len(p.Rows) > 0 {
			t.Fatal(p)
		}
	})
	t.Run("no saved assessments", func(t *testing.T) {
		doc := read(t, "assessment.list", map[string]any{})
		issues := doc["issues"].([]map[string]any)
		if doc["status"] != "ok" || doc["result_version"] != 2 || len(issues) != 1 || issues[0]["code"] != "assessment_pair_required" ||
			doc["result"].(inspect.Page[inspect.Assessment]).Total != 0 || len(doc["next_actions"].([]inspect.NextAction)) != 0 {
			t.Fatal(doc)
		}
	})
	t.Run("discover missing evidence without changing scope", func(t *testing.T) {
		for _, tc := range []struct {
			name, next string
			args       map[string]any
		}{
			{"risk.compare", "assessment.list", map[string]any{"before": "unavailable", "after": req.Ref.ID}},
			{"collection.resolve", "controller.list", map[string]any{"operation": "config.aps"}},
		} {
			tc.args["device_key"] = req.DeviceKey
			doc := read(t, tc.name, tc.args)
			links := doc["next_actions"].([]inspect.NextAction)
			if doc["status"] != "partial" || len(links) != 1 || links[0].Operation != "wireless."+tc.next ||
				links[0].Arguments.DeviceKey != req.DeviceKey || links[0].Arguments.Environment != "" {
				t.Fatalf("missing evidence lost selected scope: %+v", doc)
			}
			read(t, tc.next, actionInput(t, links[0]))
		}
	})
	t.Run("risk group to exact findings", func(t *testing.T) {
		const rule = "wireless.radio_busy"
		choices := read(t, "collection.resolve", map[string]any{"operation": "risk.summary", "rule": rule})["result"].(inspect.Page[inspect.CollectionChoice])
		if choices.Total != 1 || !choices.Rows[0].Recommended || len(choices.Scope.RequiredDimensions) != 1 || choices.Scope.Rule != rule {
			t.Fatal(choices)
		}
		doc := read(t, "risk.summary", map[string]any{"collection_id": choices.Rows[0].CollectionID, "rule": rule, "device_key": req.DeviceKey})
		g := doc["result"].(inspect.Page[inspect.RiskGroup])
		links := doc["next_actions"].([]inspect.NextAction)
		if len(g.Rows) != 1 || len(links) != 1 || links[0].Operation != "wireless.risk.list" || links[0].Arguments.DeviceKey != req.DeviceKey || links[0].Arguments.Confirmation != g.Rows[0].Confirmation {
			t.Fatal(g, links)
		}
		p := read(t, "risk.list", actionInput(t, links[0]))["result"].(inspect.Page[inspect.Finding])
		if g.Rows[0].Count != p.Total || p.Rows[0].PolicyID != g.Rows[0].PolicyID {
			t.Fatal(g, p)
		}
	})
	for _, name := range []string{"client.associations", "client.diagnose"} {
		t.Run(name+" missing station", func(t *testing.T) {
			for _, target := range []string{"02:00:5e:20:fe:fe", "192.0.2.250"} {
				doc := read(t, name, map[string]any{"target": target, "device_key": req.DeviceKey, "collection_id": req.Ref.ID})
				links := doc["next_actions"].([]inspect.NextAction)
				if strings.Contains(target, ".") {
					if len(links) != 0 {
						t.Fatal("IP must not be treated as a MAC", links)
					}
					continue
				}
				if len(links) != 1 || links[0].Operation != "wireless.auth.sessions" || links[0].Arguments.CollectionID != req.Ref.ID || links[0].Arguments.DeviceKey != req.DeviceKey {
					t.Fatal(links)
				}
				read(t, "auth.sessions", actionInput(t, links[0]))
			}
		})
	}
}
