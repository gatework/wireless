package cli_test

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/wireless/operator"
)

func TestAssistantStationDisclosure(t *testing.T) {
	home := labHome(t, ac1)
	snapshot := importRuntime(t, home, snapshotRoot(t))
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, ".gatework"))
	t.Setenv("GATEWORK_DATA_HOME", "")
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	t.Setenv("WIRELESS_CONFIG", "")
	t.Setenv("WIRELESS_SNAPSHOT", "")
	for _, tc := range []struct {
		mode    string
		catalog []op.Operation
	}{
		{"personal", operator.AssistantOperations()},
		{"bound", operator.OperationsForEnvironment("lab", t.TempDir())},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			registry, err := op.NewRegistry(tc.catalog)
			if err != nil {
				t.Fatal(err)
			}
			const query = "wireless.find"
			args := map[string]any{"target": "192.0.2.10", "snapshot": snapshot}
			granted := operator.WithSensitiveRead(t.Context())
			for _, allow := range []bool{false, true, false} {
				delete(args, "include_sensitive")
				if allow {
					args["include_sensitive"] = true
					if d, e := registry.Call(t.Context(), query, args, nil); e == nil && d["result"] != nil {
						t.Fatal("caller authorized itself")
					}
				}
				doc, err := registry.Call(granted, query, args, nil)
				if allow && tc.mode == "personal" {
					if err == nil && doc["result"] != nil {
						t.Fatal("personal MCP accepted sensitive data")
					}
					continue
				}
				if err != nil || doc["status"] != "ok" {
					t.Fatalf("find: %v %v", err, doc["issues"])
				}
				b, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				body := string(b)
				for _, v := range []string{"192.0.2.10", "02:00:5e:10:00:01", `"radio_id"`, `"ap_id"`, `"device_key"`} {
					if !strings.Contains(body, v) {
						t.Errorf("missing %s", v)
					}
				}
				for _, v := range []string{"alice", "AP-1F-01", "Corp"} {
					if strings.Contains(body, v) != allow {
						t.Errorf("allow=%v: %s disclosure mismatch", allow, v)
					}
				}
				for _, v := range []string{"display wlan", `"extra"`, home} {
					if strings.Contains(body, v) {
						t.Errorf("private value exposed %s", v)
					}
				}
			}
			args["target"] = "alice"
			if d, err := registry.Call(granted, query, args, nil); !errors.Is(err, op.ErrDenied) && (err != nil || d["result"] != nil || d["issues"] == nil) {
				t.Fatalf("private selector: %v %v", err, d["status"])
			}
		})
	}
}
