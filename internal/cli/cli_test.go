package cli_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/sightings"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

// snapshotRoot writes the H3C fixtures as one controller's capture.
func snapshotRoot(t *testing.T) string {
	t.Helper()
	files := map[string]string{
		h3c.CommandClients: "clients.txt", h3c.CommandAccessPoints: "aps.txt", h3c.CommandBSS: "bss.txt",
		h3c.CommandDot1X: "dot1x.txt", h3c.CommandMAC: "mac.txt", h3c.CommandConflicts: "conflicts.txt",
		h3c.CommandBlocked: "blocked.txt", h3c.CommandConfiguration: "config.txt",
	}
	c := capture.Capture{Host: netip.MustParseAddr("198.51.100.1"), Prompt: "<AC-1>"}
	for command, name := range files {
		body, err := os.ReadFile(filepath.Join("..", "..", "vendors", "h3c", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		c.Outputs = append(c.Outputs, capture.Output{Command: command, Raw: string(body),
			RecordedAt: time.Date(2026, 11, 13, 7, 47, 0, 0, time.UTC)})
	}
	root := t.TempDir()
	st, err := snapshot.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	return root
}

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := cli.Run(t.Context(), args, cli.Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Home: t.TempDir(),
	})
	return code, out.String(), errOut.String()
}

func TestRun_queries(t *testing.T) {
	t.Parallel()
	root := snapshotRoot(t)
	tests := []struct {
		args []string
		code int
		want []string
	}{
		{[]string{"find", "192.0.2.10"}, cli.ExitOK, []string{"AP-1F-01", "Corp", "alice", "802.1X"}},
		{[]string{"find", "nobody-here"}, cli.ExitIncomplete, []string{"未找到"}},
		{[]string{"client", "0200-5e10-0001"}, cli.ExitOK, []string{"授权VLAN 120", "corp-domain", "信道 44", "诊断", "利用率 82%"}},
		{[]string{"client", "0600-5e10-0002"}, cli.ExitOK, []string{"PSK+MAC", "随机 MAC", "冲突"}},
		{[]string{"ap", "AP-1F-01"}, cli.ExitOK, []string{"WA6330", "0200-5e20-0022", "终端（1"}},
		{[]string{"auth", "--method", "dot1x"}, cli.ExitOK, []string{"alice", "corp-domain"}},
		{[]string{"auth", "--vlan", "200-210"}, cli.ExitOK, []string{"staff-domain"}},
		{[]string{"conflicts", "--ip", "192.0.2.0/24"}, cli.ExitOK, []string{"192.0.2.11", "2"}},
		{[]string{"summary"}, cli.ExitOK, []string{"AC-1", "1/2", "3/64", "Corp"}},
		{[]string{"health"}, cli.ExitOK, []string{"AP 未处于 Run 状态", "TKIP"}},
		{[]string{"kick", "192.0.2.10", "--plan"}, cli.ExitOK, []string{"reset wlan client mac-address 0200-5e10-0001"}},
		{[]string{"kick", "alice", "--plan"}, cli.ExitOK, []string{"0200-5e10-0001"}},
		{[]string{"kick", "0200-5e10-00ff", "--plan"}, cli.ExitIncomplete, []string{"不在线"}},
		{[]string{"block", "add", "192.0.2.10", "--plan"}, cli.ExitOK, []string{"wlan static-blacklist mac-address 0200-5e10-0001 ; return ; reset wlan client"}},
		{[]string{"block", "add", "０２００－５ｅ１０－００ｆｆ", "--plan"}, cli.ExitOK, []string{"wlan static-blacklist mac-address 0200-5e10-00ff ; return"}},
		{[]string{"block", "add", "5e10", "--plan"}, cli.ExitIncomplete, []string{"--all"}},

		{[]string{"192.0.2.10"}, cli.ExitOK, []string{"结论", "质量"}},
		{[]string{"rf"}, cli.ExitOK, []string{"信道规划", "default-group"}},
		{[]string{"roam"}, cli.ExitOK, []string{"没有漫游轨迹", "疑似粘滞"}},
	}
	for _, tc := range tests {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			t.Parallel()
			code, out, errOut := run(t, append(tc.args, "--snapshot", root)...)
			if code != tc.code {
				t.Fatalf("exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, tc.code, out, errOut)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
		})
	}
}

func TestActionOutputStreams(t *testing.T) {
	t.Parallel()
	src := snapshotRoot(t)
	code, out, diag := run(t, "block", "add", "0200-5e10-0001", "--snapshot", src, "--json")
	if code != cli.ExitIncomplete || out != "" || !strings.Contains(diag, "--yes") {
		t.Fatalf("unconfirmed action: exit %d, stdout %q, stderr %q", code, out, diag)
	}
	code, out, diag = run(t, "kick", "192.0.2.10", "--snapshot", src, "--plan", "--json")
	var doc struct{ Result []struct{ Commands []string } }
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result) != 1 || len(doc.Result[0].Commands) == 0 {
		t.Fatalf("plan: exit %d, stdout %q, stderr %q", code, out, diag)
	}
}

func TestLookupMissingJSON(t *testing.T) {
	t.Parallel()
	root := snapshotRoot(t)
	for _, args := range [][]string{{"nobody-here"}, {"find", "nobody-here"}, {"client", "nobody-here"}} {
		code, out, _ := run(t, append(args, "--json", "--snapshot", root)...)
		if code != cli.ExitIncomplete || !json.Valid([]byte(out)) {
			t.Errorf("%v: exit %d, JSON %q", args, code, out)
		}
	}
}

func TestClientSnapshotWithOnlyAuthentication(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	host := netip.MustParseAddr("192.0.2.1")
	body := "Total connections: 1\nUser MAC address: 0200-5e10-0001\nUsername: example\n"
	c := capture.Capture{Host: host, Outputs: []capture.Output{{Command: h3c.CommandDot1X, Raw: body, RecordedAt: time.Now()}}}
	if err := snapshot.WriteDir(t.Context(), filepath.Join(root, host.String()), c); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(t, "client", "0200-5e10-0001", "--snapshot", root, "--json")
	var doc struct{ Result wireless.Result }
	if code != cli.ExitIncomplete || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.Sessions) != 1 {
		t.Fatalf("orphan authentication session: exit %d, sessions %d, stderr %s", code, len(doc.Result.Sessions), diag)
	}
}

func TestRun_findJSON(t *testing.T) {
	t.Parallel()
	code, out, _ := run(t, "find", "alice", "--json", "--snapshot", snapshotRoot(t))
	if code != cli.ExitOK {
		t.Fatalf("exit %d", code)
	}
	var doc struct {
		Freshness struct {
			Mode        string            `json:"mode"`
			Controllers []json.RawMessage `json:"controllers"`
		} `json:"freshness"`
		Result struct {
			Clients []struct {
				Client struct {
					MAC string `json:"mac"`
				} `json:"client"`
				Access string `json:"access"`
			} `json:"clients"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Freshness.Mode != "offline" || len(doc.Freshness.Controllers) != 1 {
		t.Errorf("freshness = %+v", doc.Freshness)
	}
	r := doc.Result
	if len(r.Clients) != 1 || r.Clients[0].Client.MAC != "02:00:5e:10:00:01" || r.Clients[0].Access != "802.1X" {
		t.Errorf("json = %+v", r)
	}
}

// A controller without a capture still belongs to the coverage of a query.
func TestFindReportsUncachedTarget(t *testing.T) {
	t.Parallel()
	cfg := filepath.Join(t.TempDir(), "wireless.yml")
	if err := os.WriteFile(cfg, []byte("controllers:\n  - {host: 198.51.100.2, name: AC-2}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(t, "find", "alice", "--config", cfg, "--snapshot", snapshotRoot(t), "--offline", "--json")
	var doc struct {
		Freshness struct {
			Controllers []struct{ Host, Skipped string }
		}
	}
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil {
		t.Fatalf("exit %d: %s %s", code, diag, out)
	}
	for _, c := range doc.Freshness.Controllers {
		if c.Host == "198.51.100.2" && c.Skipped != "" {
			return
		}
	}
	t.Errorf("missing uncached controller: %s", out)
}

func TestRun_emptySnapshot(t *testing.T) {
	t.Parallel()
	code, _, errOut := run(t, "find", "x", "--snapshot", t.TempDir())
	if code != cli.ExitIncomplete || !strings.Contains(errOut, "wireless collect") {
		t.Errorf("exit %d stderr %q", code, errOut)
	}
}

func TestRun_roamTimeline(t *testing.T) {
	t.Parallel()
	root := snapshotRoot(t)
	m, _ := wireless.ParseMAC("0200-5e10-0001")
	now := time.Now().UTC().Truncate(time.Minute)
	var obs []roam.Observation
	for i, ap := range []string{"AP-1F-01", "AP-1F-02", "AP-1F-01", "AP-1F-02"} {
		obs = append(obs, roam.Observation{At: now.Add(time.Duration(i-4) * 2 * time.Minute), Host: "198.51.100.1", MAC: m, AP: ap, Channel: 44, RSSI: 20, Online: time.Minute})
	}
	if err := sightings.Open(root, 0, nil).Append(t.Context(), obs); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "roam", "alice", "--cache", root)
	if code != cli.ExitOK || !strings.Contains(out, "乒乓漫游：AP-1F-01↔AP-1F-02") || !strings.Contains(out, "漫游") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	code, out, _ = run(t, "health", "--cache", root)
	if code != cli.ExitOK || !strings.Contains(out, "终端乒乓漫游") {
		t.Errorf("health exit %d:\n%s", code, out)
	}
}

func TestCacheImportOutputFailure(t *testing.T) {
	t.Parallel()
	src := snapshotRoot(t)
	for _, format := range [][]string{nil, {"--json"}} {
		reader, writer := io.Pipe()
		_ = reader.Close()
		var diag bytes.Buffer
		code := cli.Run(t.Context(), append([]string{"cache", "import", src}, format...), cli.Env{
			Home: t.TempDir(), Stdout: writer, Stderr: &diag,
		})
		_ = writer.Close()
		if code != cli.ExitIncomplete || !strings.Contains(diag.String(), io.ErrClosedPipe.Error()) {
			t.Errorf("flags %v: exit %d, stderr %q", format, code, diag.String())
		}
	}
}

func TestRun_cacheLifecycle(t *testing.T) {
	t.Parallel()
	src := snapshotRoot(t)
	home := t.TempDir()
	env := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := cli.Run(t.Context(), args, cli.Env{
			Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Home: home,
		})
		return code, out.String(), errOut.String()
	}
	if code, _, errOut := env("summary"); code != cli.ExitIncomplete || !strings.Contains(errOut, "--snapshot") {
		t.Fatalf("empty cache: %d %s", code, errOut)
	}
	code, out, errOut := env("summary", "--snapshot", src)
	if code != cli.ExitOK || strings.Contains(errOut, "导入 1 台") || !strings.Contains(errOut, "数据：1 台 AC") {
		t.Fatalf("import: %d\n%s\n%s", code, out, errOut)
	}
	if code, _, _ := env("summary", "--offline"); code != cli.ExitIncomplete {
		t.Fatalf("historical query populated cache: exit %d", code)
	}
	if code, _, _ := env("summary", "--snapshot", src, "--live"); code == cli.ExitOK {
		t.Fatal("live accepted fixed snapshot")
	}
	for _, tc := range []struct {
		args []string
		key  string
		want int
	}{
		{[]string{"cache", "import", src}, "updated", 1},
		{[]string{"cache", "refresh", "--offline"}, "devices", 1},
		{[]string{"cache", "prune"}, "removed", 0},
	} {
		code, body, diag := env(append(tc.args, "--json")...)
		var doc struct{ Result map[string]int }
		if code != cli.ExitOK || json.Unmarshal([]byte(body), &doc) != nil {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q", tc.args, code, body, diag)
		}
		if got, ok := doc.Result[tc.key]; !ok || got != tc.want {
			t.Errorf("%v: result = %v", tc.args, doc.Result)
		}
	}
	if code, body, diag := env("cache", "refresh", "--offline", "--all", "--json"); code != cli.ExitError || body != "" || !strings.Contains(diag, "离线") {
		t.Errorf("offline forced refresh: exit %d, stdout %q, stderr %q", code, body, diag)
	}
	// No flag needed afterwards; nothing is imported again.
	code, again, errOut := env("summary")
	if code != cli.ExitOK || again != out || strings.Contains(errOut, "导入") || !strings.Contains(errOut, "仅用缓存") {
		t.Fatalf("cached run: %d\n%s\n%s", code, again, errOut)
	}
	if code, out, _ := env("status"); code != cli.ExitOK || !strings.Contains(out, "AC-1") || !strings.Contains(out, "天前") {
		t.Errorf("status: %d\n%s", code, out)
	}
	code, body, diag := env("status", "--json")
	var status struct {
		Result struct{ Controllers []struct{ Name string } }
	}
	if code != cli.ExitOK || json.Unmarshal([]byte(body), &status) != nil || len(status.Result.Controllers) != 1 || status.Result.Controllers[0].Name != "AC-1" {
		t.Fatalf("cached JSON status: exit %d, stdout %q, stderr %q", code, body, diag)
	}

	if code, _, errOut := env("summary", "-c", "nope"); code != cli.ExitIncomplete || !strings.Contains(errOut, "可选：AC-1") {
		t.Errorf("no match: %d %s", code, errOut)
	}
	if code, _, errOut := env("fnd", "192.0.2.10"); code != cli.ExitIncomplete || !strings.Contains(errOut, "find") {
		t.Errorf("suggestion: %d %s", code, errOut)
	}
	if code, _, errOut := env("find", ""); code != cli.ExitError || !strings.Contains(errOut, "查询内容为空") {
		t.Errorf("empty query: %d %s", code, errOut)
	}
	if code, _, _ := env("health", "--fail-on", "medium"); code != cli.ExitFindings {
		t.Errorf("fail-on exit = %d", code)
	}
	if code, out, _ := env("conflicts"); code != cli.ExitOK || !strings.Contains(out, "两 MAC 反复互抢") && !strings.Contains(out, "偶发") {
		t.Errorf("conflicts: %d\n%s", code, out)
	}
}

func TestOfflineImportPreview(t *testing.T) {
	src := snapshotRoot(t)
	dst := filepath.Join(t.TempDir(), "cache")
	args := []string{"cache", "import", src, "--offline", "--env-file", filepath.Join(t.TempDir(), "absent"), "--cache-dir", dst, "--json"}
	check := func(want int, flags ...string) {
		t.Helper()
		code, out, diag := run(t, append(args, flags...)...)
		var result struct{ Result snapshot.ImportResult }
		if code != 0 || json.Unmarshal([]byte(out), &result) != nil || result.Result.Devices != 1 || result.Result.Updated != want {
			t.Fatalf("exit %d, stdout %s, stderr %s", code, out, diag)
		}
	}
	check(1, "--dry-run")
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("preview created destination: %v", err)
	}
	check(1)
	check(0, "--dry-run")
	check(0)
}

func TestSnapshotSelectorUsesInventoryIdentity(t *testing.T) {
	root := snapshotRoot(t)
	cfg := filepath.Join(t.TempDir(), "wireless.yml")
	if err := os.WriteFile(cfg, []byte("controllers:\n  - {host: 198.51.100.1, name: inventory-alias}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--select", "--controller", "-c"} {
		code, _, diag := run(t, "summary", "--snapshot", root, "--settings", cfg, flag, "inventory-*", "--json")
		if code != cli.ExitOK {
			t.Fatalf("%s exit %d: %s", flag, code, diag)
		}
	}
	code, _, diag := run(t, "summary", "--snapshot", root, "--select", "unknown=x")
	if code != cli.ExitError {
		t.Fatalf("invalid selector exit %d: %s", code, diag)
	}
}

// An unrelated broken payload must stay unopened, including for legacy
// prompt names. A fixed query must also work with an unusable active cache.
func TestFixedSnapshotReadScope(t *testing.T) {
	t.Parallel()
	root := snapshotRoot(t)
	host := netip.MustParseAddr("198.51.100.2")
	dir := filepath.Join(root, host.String())
	if err := snapshot.WriteDir(t.Context(), dir, capture.Capture{Host: host, Prompt: "<other>", Outputs: []capture.Output{
		{Command: h3c.CommandClients, Raw: "test", RecordedAt: time.Now()},
	}}); err != nil {
		t.Fatal(err)
	}
	payloads, err := filepath.Glob(filepath.Join(dir, "*.output"))
	if err != nil || len(payloads) != 1 {
		t.Fatal("missing synthetic payload")
	}
	if err := os.WriteFile(payloads[0], []byte("invalid digest"), 0o600); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(t.TempDir(), "active")
	if err := os.WriteFile(active, []byte("active"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"summary", "status"} {
		for _, selector := range [][]string{
			{"-c", "198.51.100.1/32"}, {"--select", "ip=198.51.100.1-198.51.100.1"},
			{"--select", "hostname=AC-1"}, {"--exclude", "198.51.100.2"}, {"--exclude", "hostname=other"},
		} {
			args := []string{command, "--snapshot", root, "--cache-dir", active, "--env-file", filepath.Join(active, "absent"), "--json"}
			code, out, diag := run(t, append(args, selector...)...)
			var doc struct {
				Freshness struct {
					Mode        string
					Controllers []struct{ Host string }
				}
			}
			if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || doc.Freshness.Mode != "offline" ||
				len(doc.Freshness.Controllers) != 1 || doc.Freshness.Controllers[0].Host != "198.51.100.1" {
				t.Fatalf("%s %v: exit %d, coverage %+v, stderr %s", command, selector, code, doc.Freshness, diag)
			}
		}
	}
	if code, _, diag := run(t, "summary", "--snapshot", root, "--select", host.String()); code != cli.ExitIncomplete || !strings.Contains(diag, "corrupt") {
		t.Fatalf("selected corrupt snapshot: exit %d, stderr %s", code, diag)
	}
}

func TestEnvironmentFiltersSnapshotByInventory(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"lab.yml":     "inventory: devices.yml\nenv_file: absent.env\n",
		"devices.yml": "devices:\n  - {id: ac1, platform: h3c_wireless, mgmt: 198.51.100.1, site: hq}\n  - {id: sw1, platform: cisco_nxos, mgmt: 198.51.100.2, site: hq}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	src := snapshotRoot(t)
	importSource := func(want int, flags ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		args := []string{"cache", "import", src, "--environment", "lab", "--offline", "--json"}
		code := cli.Run(t.Context(), append(args, flags...), cli.Env{Home: home, Stdout: &out, Stderr: &diag})
		var doc struct{ Result snapshot.ImportResult }
		if code != cli.ExitOK || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Result.Updated != want || doc.Result.Devices != 1 {
			t.Fatalf("import exit %d: %s %s", code, diag.String(), out.String())
		}
	}
	importSource(1, "--dry-run")
	env := nboot.Env{Home: home}
	if _, err := os.Stat(env.SharedDir("cache")); !os.IsNotExist(err) {
		t.Fatalf("preview wrote cache: %v", err)
	}
	importSource(1)
	importSource(0)
	// Verify the import through the independent connector-facing device store.
	raw, err := snapshot.ReadAll(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "ac1", Mgmt: raw[0].Host, Platform: h3c.Platform}
	st, err := snapshot.OpenDevice(filepath.Join(env.SharedDir("cache"), "lab"), d)
	if err != nil {
		t.Fatal(err)
	}
	if c, ok, err := st.Load(t.Context(), d.Mgmt); err != nil || !ok || len(c.Outputs) != len(raw[0].Outputs) {
		t.Fatalf("shared import outputs %d: %v", len(c.Outputs), err)
	}
	// The profile names an absent credentials file. Both cache modes must
	// return the imported data without opening it.
	for _, mode := range [][]string{nil, {"--offline"}} {
		var out, diag bytes.Buffer
		args := append([]string{"find", "alice", "--environment", "lab", "--json"}, mode...)
		code := cli.Run(t.Context(), args, cli.Env{Home: home, Stdout: &out, Stderr: &diag,
			Now: func() time.Time { return raw[0].RecordedAt().Add(time.Second) }})
		if code != cli.ExitOK || !strings.Contains(out.String(), "02:00:5e:10:00:01") {
			t.Fatalf("shared runtime %v exit %d: %s %s", mode, code, diag.String(), out.String())
		}
	}

	for _, tc := range []struct {
		sel  string
		code int
	}{{"site=hq", cli.ExitOK}, {"id=sw1", cli.ExitIncomplete}} {
		var out, diag bytes.Buffer
		got := cli.Run(t.Context(), []string{"summary", "--environment", "lab", "--snapshot", src, "--select", tc.sel, "--json"}, cli.Env{Home: home, Stdout: &out, Stderr: &diag})
		if got != tc.code {
			t.Fatalf("%s exit %d: %s", tc.sel, got, diag.String())
		}
		if got == cli.ExitOK {
			var doc struct {
				Freshness struct{ Controllers []struct{ Host string } }
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Freshness.Controllers) != 1 || doc.Freshness.Controllers[0].Host != "198.51.100.1" {
				t.Fatalf("unexpected coverage %v", doc.Freshness)
			}
		}
	}
}
