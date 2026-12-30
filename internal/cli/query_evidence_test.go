package cli_test

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestEmptyQueryResults(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	for _, args := range [][]string{{"auth", "--user", "no-such-user"}, {"conflicts", "--ip", "192.0.2.249"}, {"ap", "unassigned-ap"}} {
		for _, jsonMode := range []bool{false, true} {
			query := slices.Concat(args, []string{"--snapshot", id})
			if jsonMode {
				query = append(query, "--json")
			}
			code, out, diag := labRun(t, home, query...)
			if code != cli.ExitOK {
				t.Fatalf("%v: exit %d stdout %q stderr %q", query, code, out, diag)
			}
			if jsonMode {
				var body struct {
					Status string
					Result json.RawMessage
				}
				if err := json.Unmarshal([]byte(out), &body); err != nil || body.Status != "ok" || string(body.Result) != "[]" {
					t.Fatalf("%v: expected empty JSON array, got %s", query, out)
				}
			} else if !strings.Contains(out, "未找到") {
				t.Fatalf("%v: missing not found message %s", query, out)
			}
		}
	}
	for _, ip := range []string{"", "alice", "0200-5e10-0001", "192.0.2.0/99"} {
		code, out, diag := labRun(t, home, "conflicts", "--ip", ip, "--snapshot", id)
		if code != cli.ExitError || !strings.Contains(diag, "--ip") {
			t.Fatalf("invalid --ip %q: exit %d stdout %q stderr %q", ip, code, out, diag)
		}
	}
}

func TestRFAndConflictEvidence(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	src := snapshotRoot(t)
	st, err := snapshot.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	c, ok, err := st.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
	if err != nil || !ok {
		t.Fatal(err)
	}
	const association = "\nAP name: LAB-1\nRadio ID: 1\nChannel: 5\nSSID: Lab\n"
	for i := range c.Outputs {
		o := &c.Outputs[i]
		switch o.Command {
		case h3c.CommandClients:
			o.Raw = "MAC address: 0200-5e10-0001" + association + "RSSI: N/A\n" +
				"MAC address: 0200-5e10-0002" + association + "RSSI: 10\n" +
				"MAC address: 0200-5e10-0003" + association + "RSSI: 30\n" +
				"MAC address: 0200-5e10-0004" + association + "RSSI: 35\n"
			o.RecordedAt = o.RecordedAt.Add(30 * 24 * time.Hour)
		case h3c.CommandAccessPoints:
			o.Raw = "AP name: LAB-1\nState: Run\nRadio 1:\n    State: Up\n    Type: 802.11ax(6GHz)\n    Channel: 5\n    Channel usage(%): N/A\n"
		}
	}
	if err := st.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	// The old AP can still supply a channel plan, but cannot identify this
	// client's band or quality. Keep the client's own RSSI independently.
	skew := importRuntime(t, home, src)
	if code, text, _ := labRun(t, home, "rf", "--snapshot", skew); code != cli.ExitIncomplete || !strings.Contains(text, "6G") || !strings.Contains(text, "跳过 1 台 AC") || strings.Contains(text, "0/0/3") {
		t.Fatalf("misaligned radio: exit=%d %s", code, text)
	}
	if code, text, _ := labRun(t, home, "client", "0200-5e10-0002", "--snapshot", skew); code != cli.ExitOK || strings.Contains(text, "6G") || !strings.Contains(text, "RSSI 10") {
		t.Fatalf("misaligned client: exit=%d %s", code, text)
	}
	if code, text, _ := labRun(t, home, "ap", "--weak", "20", "--snapshot", skew); code != cli.ExitIncomplete || strings.Contains(text, "LAB-1") {
		t.Fatalf("misaligned AP: exit=%d %s", code, text)
	}
	// Bring the RF tables into the same window while preserving the
	// independent conflict table clock thirty days earlier.
	for i := range c.Outputs {
		o := &c.Outputs[i]
		if o.Command == h3c.CommandAccessPoints || o.Command == h3c.CommandConfiguration {
			o.RecordedAt = o.RecordedAt.Add(30 * 24 * time.Hour)
		}
	}
	if err := st.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	id := importRuntime(t, home, src)
	runQuery := func(args ...string) string {
		t.Helper()
		code, out, diag := labRun(t, home, append(args, "--snapshot", id)...)
		if code != cli.ExitOK {
			t.Fatalf("%v: exit %d stdout %q stderr %q", args, code, out, diag)
		}
		return out
	}
	var summary struct {
		Result struct {
			Controllers []struct {
				Recent int `json:"recent_conflicts"`
			}
			SSIDs []struct {
				Band24  int     `json:"band_24"`
				Band6   int     `json:"band_6"`
				Samples int     `json:"rssi_samples"`
				Mean    float64 `json:"mean_rssi"`
				Weak    float64 `json:"weak_percent"`
			}
		}
	}
	if err := json.Unmarshal([]byte(runQuery("summary", "--json")), &summary); err != nil || len(summary.Result.Controllers) != 1 || len(summary.Result.SSIDs) != 1 {
		t.Fatalf("summary %v %v", summary, err)
	}
	ssid := summary.Result.SSIDs[0]
	if summary.Result.Controllers[0].Recent != 1 || ssid.Band6 != 4 || ssid.Band24 != 0 || ssid.Samples != 3 || ssid.Mean != 25 || ssid.Weak != 100.0/3 {
		t.Fatalf("summary %v", summary)
	}
	if text := runQuery("rf"); !strings.Contains(text, "0/0/3") || !strings.Contains(text, "6G") {
		t.Fatalf("band counts: %s", text)
	}
	if text := runQuery("client", "0200-5e10-0001"); !strings.Contains(text, "RSSI -") || !strings.Contains(text, "利用率 -") || !strings.Contains(text, "6G") {
		t.Fatalf("unmeasured client: %s", text)
	}
	for _, tc := range []struct {
		weak string
		want int
	}{{"10", 0}, {"20", 1}} {
		var doc struct {
			Status string
			Result []json.RawMessage
		}
		code, data, _ := labRun(t, home, "ap", "--weak", tc.weak, "--json", "--snapshot", id)
		if err := json.Unmarshal([]byte(data), &doc); err != nil || code != cli.ExitIncomplete || doc.Status != "partial" || doc.Result == nil || len(doc.Result) != tc.want {
			t.Fatalf("ap --weak %s: %s", tc.weak, data)
		}
	}
	if code, _, _ := labRun(t, home, "ap", "--weak", "-1", "--snapshot", id); code != cli.ExitError {
		t.Fatalf("negative RSSI threshold accepted: %d", code)
	}
	if code, text, _ := labRun(t, home, "ap", "LAB-1", "--weak", "20", "--snapshot", id); code != cli.ExitIncomplete || strings.Contains(text, "0200-5e10-0001") || !strings.Contains(text, "0200-5e10-0002") || strings.Contains(text, "0200-5e10-0003") {
		t.Fatalf("weak filter: %s", text)
	}
	if text := runQuery("conflicts", "--days", "7"); !strings.Contains(text, "192.0.2.11") {
		t.Fatalf("wrong conflict window: %s", text)
	}
}
