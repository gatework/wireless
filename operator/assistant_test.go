package operator

import (
	"encoding/json"
	"strings"
	"testing"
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
