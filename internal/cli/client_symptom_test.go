package cli_test

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestClientSymptomPanel(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	for _, symptom := range []string{"auto", "slow", "connect", "disconnect", "roam", "address", "shortcut"} {
		t.Run(symptom, func(t *testing.T) {
			t.Parallel()
			args := []string{"client", "alice", "--symptom", symptom}
			if symptom == "shortcut" {
				args = []string{"alice"}
			}
			code, out, diag := labRun(t, home, append(args, "--snapshot", id, "--select", "id=ac1")...)
			if code != cli.ExitOK {
				t.Fatalf("exit %d: %s", code, diag)
			}
			for _, want := range []string{"优先结论", "已核实", "有依据推断", "待核实", "同射频", "下一步", "授权VLAN 120", "利用率 82%"} {
				if !strings.Contains(out, want) {
					t.Errorf("missing %s from %s", want, out)
				}
			}
			if strings.Index(out, "优先结论") > strings.Index(out, "位置") {
				t.Errorf("diagnosis hidden after raw details: %s", out)
			}
			lead, _, _ := strings.Cut(out, "证据 ")
			want := map[string]string{
				"auto": "VLAN 100", "shortcut": "VLAN 100", "slow": "可能与干扰有关",
				"connect": "VLAN 100", "disconnect": "Echo", "roam": "缺少连续轨迹", "address": "VLAN 100",
			}
			if !strings.Contains(lead, want[symptom]) || strings.Contains(out, "主因") {
				t.Fatalf("misleading or unrelated priority: %s", lead)
			}
			for _, token := range []string{"--snapshot " + id, "--offline", "--environment lab", "--select id=ac1"} {
				if !strings.Contains(out, token) {
					t.Errorf("next step lost scope %s: %s", token, out)
				}
			}
			if strings.Contains(out, "wireless timeline") || strings.Contains(out, "--live") {
				t.Errorf("next step left the fixed snapshot: %s", out)
			}
			// The synthetic inputs use only simple shell words.
			_, tail, _ := strings.Cut(out, "wireless ")
			line, _, _ := strings.Cut(tail, "\n")
			if line == "" {
				t.Fatal("missing read-only follow-up")
			}
			var stdout, stderr bytes.Buffer
			got := cli.Run(t.Context(), strings.Fields(line), cli.Env{
				Home: home, Environ: []string{}, Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr,
			})
			if got != cli.ExitOK && (got != cli.ExitIncomplete || !strings.HasPrefix(line, "roam ")) {
				t.Errorf("invalid follow-up %q: %d %s", line, got, stderr.String())
			}
		})
	}
}

func TestClientSymptomEvidenceBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		partial bool
	}{
		{"measured peers", false}, {"incomplete client list", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home, root := labHome(t, ac1), snapshotRoot(t)
			st, err := snapshot.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			c, found, err := st.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
			if err != nil || !found {
				t.Fatalf("load synthetic snapshot: found=%v err=%v", found, err)
			}
			for i := range c.Outputs {
				o := &c.Outputs[i]
				if o.Command != h3c.CommandClients {
					continue
				}
				common := "\nAP name: AP-1F-01\nRadio ID: 1\nChannel: 44\nSSID: Corp\n"
				o.Raw = "Total number of clients: 3\nMAC address: 0200-5e10-0001" + common + "RSSI: 40\n" +
					"MAC address: 0200-5e10-0002" + common + "RSSI: 12\n" +
					"MAC address: 0200-5e10-0003" + common + "RSSI: N/A\n"
				if tc.partial {
					o.Raw = strings.Replace(o.Raw, "clients: 3", "clients: 100", 1)
				}
			}
			if err := st.Save(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			id := importRuntime(t, home, root)
			code, out, diag := labRun(t, home, "client", "0200-5e10-0001", "--symptom", "slow", "--snapshot", id)
			if tc.partial {
				if code != cli.ExitIncomplete || !strings.Contains(out, "同射频样本不完整") || strings.Contains(out, "平均质量") {
					t.Fatalf("partial data gave peer metrics: %d %s %s", code, out, diag)
				}
				return
			}
			if code != cli.ExitOK || !strings.Contains(out, "同射频 3 台") || !strings.Contains(out, "可评分 1 台") ||
				!strings.Contains(out, "弱信号 1/1") || !strings.Contains(out, "信道忙碌") {
				t.Fatalf("peer denominator includes missing data: %d %s %s", code, out, diag)
			}
		})
	}
}

func TestClientSymptomUnresolved(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{"several candidates", []string{"client", "192.0.2.0/24", "--symptom", "address"}, []string{"无法唯一定位", "0200-5e10-0001", "0600-5e10-0002", "--select"}},
		{"shortcut multiple", []string{"192.0.2.0/24"}, []string{"无法唯一定位", "0200-5e10-0001", "0600-5e10-0002"}},
		{"conflict only", []string{"client", "0200-5e10-0077"}, []string{"无法确认终端是否离线", "历史 IP 冲突 2 条", "192.0.2.11"}},
		{"not observed", []string{"client", "0200-5e10-0099"}, []string{"未找到", "下一步"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, out, diag := labRun(t, home, append(tc.args, "--snapshot", id)...)
			if code != cli.ExitOK || strings.Contains(out, "优先结论") || strings.Contains(out, "wireless timeline") {
				t.Fatalf("diagnosed an unresolved query: %d %s %s", code, out, diag)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q from %s", want, out)
				}
			}
		})
	}
}

func TestClientSymptomCompatibility(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	for _, target := range []string{"alice", "not-present", "192.0.2.0/24"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			args := []string{"client", target, "--snapshot", id, "--json"}
			result := func(args ...string) (int, string) {
				t.Helper()
				code, out, diag := labRun(t, home, args...)
				var doc struct{ Result json.RawMessage }
				if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Result == nil {
					t.Fatalf("invalid result: %s %s", out, diag)
				}
				return code, string(doc.Result)
			}
			before, raw := result(args...)
			after, focused := result(append(args, "--symptom", "slow")...)
			if before != after || raw != focused {
				t.Fatalf("symptom changed JSON or exit code: %d/%d", before, after)
			}
		})
	}
}

func TestClientInvalidSymptom(t *testing.T) {
	t.Parallel()
	code, out, diag := run(t, "client", "alice", "--symptom", "typo", "--settings", "not-a-settings-file")
	if code != cli.ExitError || out != "" || !strings.Contains(diag, "--symptom") || !strings.Contains(diag, "disconnect") {
		t.Fatalf("invalid symptom did not fail before config: %d %q %q", code, out, diag)
	}
}

func TestClientOfflineHistoryHint(t *testing.T) {
	t.Parallel()
	root := snapshotRoot(t)
	for _, target := range []string{"0200-5e10-0099", "unknown-user"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			code, out, diag := run(t, "client", target, "--symptom", "disconnect", "--since", "2h", "--cache-dir", cacheRoot(root), "--offline")
			wantTimeline := target == "0200-5e10-0099"
			if code != cli.ExitOK || strings.Contains(out, "wireless timeline") != wantTimeline ||
				wantTimeline && !strings.Contains(out, "0200-5e10-0099 --since 2h") || strings.Contains(out, "--live") {
				t.Fatalf("unexpected history hint: %d %s %s", code, out, diag)
			}
		})
	}
}
