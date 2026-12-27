package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/wireless/operator"
)

func TestOperatorOfflineChangeWithStationFile(t *testing.T) {
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, ".gatework"))
	t.Setenv("GATEWORK_DATA_HOME", "")
	t.Setenv("GATEWORK_ENVIRONMENT", "another")
	t.Setenv("WIRELESS_CONFIG", "")
	t.Setenv("WIRELESS_SNAPSHOT", "")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "stations.txt"), []byte("192.0.2.10\n"), 0600); err != nil {
		t.Fatal(err)
	}
	items := map[string]op.Operation{}
	for _, item := range operator.OperationsForEnvironment("lab", root) {
		items[item.ID] = item
	}
	run := func(name string, args map[string]any) map[string]any {
		t.Helper()
		got, err := items[name].Invoke(operator.WithSensitiveRead(t.Context()), args)
		if err != nil || got["status"] != "ok" {
			t.Fatalf("%s: %v, %v", name, got, err)
		}
		result, err := json.Marshal(got["result"])
		if err != nil {
			t.Fatal(err)
		}
		var data map[string]any
		if err := json.Unmarshal(result, &data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	plan := run("wireless.change.plan", map[string]any{"action": "block", "include_sensitive": true, "file": "stations.txt", "snapshot": id, "targets": []any{"192.0.2.10"}, "save": true})
	digest, _ := plan["plan_id"].(string)
	if len(digest) != 64 || plan["save"] != true {
		t.Fatal(plan)
	}
	review := run("wireless.change.show", map[string]any{"reference": digest})
	selection, _ := review["selection"].(map[string]any)
	if review["plan_id"] != digest || selection["environment"] != "lab" || selection["snapshot"] != id {
		t.Fatal(review)
	}
}
