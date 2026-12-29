package operator

import (
	"encoding/json"
	"strings"
	"testing"

	op "github.com/gatework/netops/v2/operator"
)

func TestProjectionKeepsMeasurementsAndOmitsOpaqueFields(t *testing.T) {
	t.Parallel()
	raw := json.RawMessage(`{"count":9007199254740993,"dimensions":{"name":{"configuration":{"facts":4,"issues":["decode_warning"]}}},"entries":{"02:00:5e:10:00:01":["ac1"]},"coverage":{"clients":"complete","row":{"username":"private"}},"clients":[{"name":"private","extra":{"ssid":"private"},"unknown":"private","labels":{"mac":"private"},"mac":"02:00:5e:10:00:01","ap_id":12}],"receipts":[{"dimensions":[{"commands":[{"command":"private","failure":"timeout"}]}]}],"commands":["private"],"arguments":{"mac":"private"},"path":"/private"}`)
	got, err := projectJSON(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "private") {
		t.Fatal(s)
	}
	for _, field := range []string{"9007199254740993", "configuration", "ac1", "complete", "decode_warning", "ap_id", "timeout"} {
		if !strings.Contains(s, field) {
			t.Errorf("missing %s in %s", field, s)
		}
	}
}

func TestFindSelectorDiscovery(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		ops  []op.Operation
	}{{"personal", AssistantOperations()}, {"managed", OperationsForEnvironment("lab", t.TempDir())}, {"local", Operations()}} {
		count := 0
		for _, o := range tc.ops {
			if o.ID != "wireless.find" && o.ID != "wireless.find.live" {
				continue
			}
			count++
			if tc.name == "local" {
				if !strings.Contains(o.Description, "账号") {
					t.Error("local selector lost full functionality")
				}
				continue
			}
			props, _ := o.InputSchema["properties"].(map[string]any)
			target, _ := props["target"].(map[string]any)
			desc, _ := target["description"].(string)
			if !strings.Contains(o.Description, "完整 MAC") || !strings.Contains(desc, "完整 MAC") || strings.Contains(o.Description+o.Usage, "片段") {
				t.Errorf("%s: inaccurate %s discovery %q %q %q", tc.name, o.ID, o.Description, o.Usage, desc)
			}
			if tc.name == "managed" {
				field, _ := props["include_sensitive"].(map[string]any)
				d, _ := field["description"].(string)
				if !strings.Contains(d, "片段") || !strings.Contains(d, "sensitive_read") {
					t.Error("managed text lookup must document opt-in")
				}
			}
			for _, text := range []string{"d5c7", "private-user"} {
				doc, err := o.Invoke(t.Context(), map[string]any{"target": text})
				raw, marshalErr := json.Marshal(doc)
				if err != nil || marshalErr != nil || doc["status"] != "invalid" || strings.Contains(string(raw), text) || !strings.Contains(string(raw), `"field":"target"`) || !strings.Contains(string(raw), "完整 MAC") {
					t.Errorf("%s %s: missing safe target guidance", tc.name, o.ID)
				}
			}
		}
		if count != 2 {
			t.Errorf("missing find in %s", tc.name)
		}
	}
}
