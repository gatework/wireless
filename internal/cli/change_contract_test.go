package cli_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/wireless/operator"
)

func TestChangePlanRegistryProjection(t *testing.T) {
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, ".gatework"))
	t.Setenv("GATEWORK_DATA_HOME", "")
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	t.Setenv("WIRELESS_CONFIG", "")
	t.Setenv("WIRELESS_SNAPSHOT", "")
	for _, catalog := range [][]op.Operation{operator.AssistantOperations(), operator.OperationsForEnvironment("lab", t.TempDir())} {
		registry, err := op.NewRegistry(catalog)
		if err != nil {
			t.Fatal(err)
		}
		call := func(name string, args map[string]any, want string) map[string]any {
			t.Helper()
			d, err := registry.Call(t.Context(), "wireless.change."+name, args, op.Grants{"plan": true})
			if err != nil || d["status"] != want {
				t.Fatalf("change.%s: %v %#v", name, err, d)
			}
			b, err := json.Marshal(d["result"])
			if err != nil || strings.Contains(string(b), "reset wlan") || strings.Contains(string(b), "alice") {
				t.Fatalf("unexpected assistant projection: %s %v", b, err)
			}
			var result map[string]any
			if err := json.Unmarshal(b, &result); err != nil {
				t.Fatal(err)
			}
			return result
		}
		denied := call("plan", map[string]any{"action": "kick", "target": "0200-5e10-00ff", "snapshot": id}, "failed")
		if denied["issues"] == nil || denied["plan_id"] != nil {
			t.Fatal(denied)
		}
		plan := call("plan", map[string]any{"action": "block", "target": "192.0.2.10", "snapshot": id, "save": true}, "ok")
		if plan["plan_id"] == nil || plan["save_policy"] == nil || plan["save_procedures"] == nil {
			t.Fatal(plan)
		}
		show := call("show", map[string]any{"reference": plan["plan_id"]}, "ok")
		if show["plan_id"] != plan["plan_id"] || show["save_procedures"] == nil {
			t.Fatal(show)
		}
	}
}
