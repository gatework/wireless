package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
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

func TestCollectPrintsDirectoryOnce(t *testing.T) {
	home := t.TempDir()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		if c, err := listener.Accept(); err == nil {
			c.Close()
		}
	}()
	path := filepath.Join(home, "wireless.yml")
	body := fmt.Sprintf("controllers: [{host: 127.0.0.1}]\nssh: {port: %d, connect_retries: 0}\n", listener.Addr().(*net.TCPAddr).Port)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, progress bytes.Buffer
	env := cli.Env{Home: home, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &progress,
		Environ: []string{"NC_DEVICE_USERNAME=fixture", "NC_DEVICE_PASSWORD=fixture", "EXPECT_RECORD=off", "TERM=dumb"}}
	code := cli.Run(t.Context(), []string{"collect", "--settings", path}, env)
	want := filepath.Join(home, ".local", "share", "gatework", "wireless", "latest")
	if code != 1 || strings.TrimSpace(out.String()) != want || strings.Contains(progress.String(), want) {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), progress.String())
	}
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
		{[]string{"locate", "192.0.2.10"}, cli.ExitOK, []string{"AP-1F-01", "Corp", "alice", "802.1X"}},
		{[]string{"locate", "nobody-here"}, cli.ExitOK, []string{"未找到"}},
		{[]string{"client", "0200-5e10-0001"}, cli.ExitOK, []string{"授权VLAN 120", "corp-domain", "信道 44", "诊断", "利用率 82%"}},
		{[]string{"client", "0600-5e10-0002"}, cli.ExitOK, []string{"PSK+MAC", "随机 MAC", "冲突"}},
		{[]string{"ap", "AP-1F-01"}, cli.ExitOK, []string{"WA6330", "0200-5e20-0022", "终端（1"}},
		{[]string{"auth", "--method", "dot1x"}, cli.ExitOK, []string{"alice", "corp-domain"}},
		{[]string{"auth", "--vlan", "200-210"}, cli.ExitOK, []string{"staff-domain"}},
		{[]string{"conflicts", "--ip", "192.0.2.0/24"}, cli.ExitOK, []string{"192.0.2.11", "2"}},
		{[]string{"summary"}, cli.ExitOK, []string{"AC-1", "1/2", "3/64", "Corp"}},
		{[]string{"health"}, cli.ExitOK, []string{"AP 未处于 Run 状态", "TKIP"}},
		{[]string{"client", "disconnect", "plan", "192.0.2.10"}, cli.ExitOK, []string{"reset wlan client mac-address 0200-5e10-0001"}},
		{[]string{"client", "disconnect", "plan", "alice"}, cli.ExitOK, []string{"0200-5e10-0001"}},
		{[]string{"client", "disconnect", "plan", "0200-5e10-00ff"}, cli.ExitIncomplete, []string{"不在线"}},
		{[]string{"block", "add", "plan", "192.0.2.10"}, cli.ExitOK, []string{"wlan static-blacklist mac-address 0200-5e10-0001 ; return ; reset wlan client"}},
		{[]string{"block", "add", "plan", "０２００－５ｅ１０－００ｆｆ"}, cli.ExitOK, []string{"wlan static-blacklist mac-address 0200-5e10-00ff ; return"}},
		{[]string{"block", "add", "plan", "5e10"}, cli.ExitIncomplete, []string{"--all"}},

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
	code, out, diag := run(t, "block", "add", "apply", "0200-5e10-0001", "--snapshot", src, "--json")
	if code != cli.ExitIncomplete || out != "" || !strings.Contains(diag, "--yes") {
		t.Fatalf("unconfirmed action: exit %d, stdout %q, stderr %q", code, out, diag)
	}
	code, out, diag = run(t, "client", "disconnect", "plan", "192.0.2.10", "--snapshot", src, "--json")
	var doc struct{ Result []struct{ Commands []string } }
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result) != 1 || len(doc.Result[0].Commands) == 0 {
		t.Fatalf("plan: exit %d, stdout %q, stderr %q", code, out, diag)
	}
}

func TestLookupMissingJSON(t *testing.T) {
	t.Parallel()
	root := snapshotRoot(t)
	for _, args := range [][]string{{"nobody-here"}, {"locate", "nobody-here"}, {"client", "nobody-here"}} {
		code, out, _ := run(t, append(args, "--json", "--snapshot", root)...)
		if code != cli.ExitOK || !json.Valid([]byte(out)) {
			t.Errorf("%v: exit %d, JSON %q", args, code, out)
		}
	}
}

func TestRun_findJSON(t *testing.T) {
	t.Parallel()
	code, out, _ := run(t, "locate", "alice", "--json", "--snapshot", snapshotRoot(t))
	if code != cli.ExitOK {
		t.Fatalf("exit %d", code)
	}
	var doc struct {
		Freshness struct {
			Mode        string            `json:"mode"`
			Collected   bool              `json:"collection_requested"`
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
	if doc.Freshness.Mode != "offline" || doc.Freshness.Collected || len(doc.Freshness.Controllers) != 1 {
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
	code, out, diag := run(t, "locate", "alice", "--settings", cfg, "--collection-dir", snapshotRoot(t), "--json")
	var doc struct {
		Freshness struct {
			Controllers []struct {
				Host    string
				Missing []string
			}
		}
	}
	if code != cli.ExitIncomplete || json.Unmarshal([]byte(out), &doc) != nil {
		t.Fatalf("exit %d: %s %s", code, diag, out)
	}
	for _, c := range doc.Freshness.Controllers {
		if c.Host == "198.51.100.2" && len(c.Missing) > 0 {
			return
		}
	}
	t.Errorf("missing uncached controller: %s", out)
}

func TestRun_emptySnapshot(t *testing.T) {
	t.Parallel()
	code, _, errOut := run(t, "locate", "x", "--snapshot", t.TempDir())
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
	code, out, errOut := run(t, "roam", "alice", "--collection-dir", root)
	if code != cli.ExitOK || !strings.Contains(out, "乒乓漫游：AP-1F-01↔AP-1F-02") || !strings.Contains(out, "漫游") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	code, out, _ = run(t, "health", "--collection-dir", root)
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
		code := cli.Run(t.Context(), append([]string{"snapshot", "import", src}, format...), cli.Env{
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
	if code != cli.ExitOK || !strings.Contains(errOut, "已保存快照") {
		t.Fatalf("snapshot query %d: %s %s", code, out, errOut)
	}
	if code, _, _ := env("summary"); code != cli.ExitIncomplete {
		t.Fatal("external snapshot was imported")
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
		{[]string{"snapshot", "import", src}, "updated", 1},
		{[]string{"snapshot", "import", src}, "updated", 0},
		{[]string{"snapshot", "prune"}, "removed", 0},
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
	// No flag needed afterwards; nothing is imported again.
	code, again, errOut := env("summary")
	if code != cli.ExitOK || again != out || strings.Contains(errOut, "导入") || !strings.Contains(errOut, "已保存快照") {
		t.Fatalf("cached run: %d\n%s\n%s", code, again, errOut)
	}
	if code, out, _ := env("collection", "status"); code != cli.ExitOK || !strings.Contains(out, "AC-1") || !strings.Contains(out, "天前") {
		t.Errorf("status: %d\n%s", code, out)
	}
	code, body, diag := env("collection", "status", "--json")
	var status struct {
		Result struct{ Controllers []struct{ Name string } }
	}
	if code != cli.ExitOK || json.Unmarshal([]byte(body), &status) != nil || len(status.Result.Controllers) != 1 || status.Result.Controllers[0].Name != "AC-1" {
		t.Fatalf("cached JSON status: exit %d, stdout %q, stderr %q", code, body, diag)
	}

	if code, _, errOut := env("summary", "--select", "nope"); code != cli.ExitIncomplete || !strings.Contains(errOut, "没有匹配") {
		t.Errorf("no match: %d %s", code, errOut)
	}
	if code, _, errOut := env("locte", "192.0.2.10"); code != cli.ExitError || !strings.Contains(errOut, "locate") {
		t.Errorf("suggestion: %d %s", code, errOut)
	}
	if code, _, errOut := env("locate", ""); code != cli.ExitError || !strings.Contains(errOut, "查询内容为空") {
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

func TestEnvironmentFiltersSnapshotByInventory(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"lab.yml":     "inventory: devices.yml\nenv_file: absent.env\n",
		"devices.yml": "devices:\n  - {id: ac1, name: inventory-ac, platform: h3c_wireless, mgmt: 198.51.100.1, site: hq}\n  - {id: sw1, platform: cisco_nxos, mgmt: 198.51.100.2, site: hq}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	src := snapshotRoot(t)
	importSource := func(group string, want int, flags ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		args := []string{group, "import", src, "--environment", "lab", "--offline", "--format", "json"}
		code := cli.Run(t.Context(), append(args, flags...), cli.Env{Home: home, Stdout: &out, Stderr: &diag})
		var doc struct {
			Schema string
			Result struct {
				snapshot.ImportResult
				Environment string
				Kind        string
				DryRun      bool `json:"dry_run"`
			}
		}
		if code != cli.ExitOK || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Schema != "wireless."+group+".import.v1" ||
			doc.Result.Kind != "runtime" || doc.Result.Environment != "lab" || doc.Result.DryRun != (len(flags) > 0) || doc.Result.Updated != want || doc.Result.Devices != 1 {
			t.Fatalf("import exit %d: %s %s", code, diag.String(), out.String())
		}
	}
	importSource("cache", 1, "--dry-run")
	env := nboot.Env{Home: home}
	if _, err := os.Stat(env.SharedDir("cache")); !os.IsNotExist(err) {
		t.Fatalf("preview wrote cache: %v", err)
	}
	importSource("snapshot", 1)
	importSource("cache", 0)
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
	var out, diag bytes.Buffer
	code := cli.Run(t.Context(), []string{"locate", "alice", "--environment", "lab", "--offline", "--json"}, cli.Env{Home: home, Stdout: &out, Stderr: &diag})
	if code != cli.ExitOK || !strings.Contains(out.String(), "02:00:5e:10:00:01") {
		t.Fatalf("shared runtime exit %d: %s %s", code, diag.String(), out.String())
	}

	var status, statusErr bytes.Buffer
	code = cli.Run(t.Context(), []string{"cache", "status", "--environment", "lab", "--offline", "--select", "site=hq", "--json"}, cli.Env{Home: home, Stdout: &status, Stderr: &statusErr})
	var coverage struct {
		Schema string
		Result struct {
			Environment string
			Devices     []struct {
				Device  string
				Answers int
			}
		}
	}
	if code != cli.ExitOK || json.Unmarshal(status.Bytes(), &coverage) != nil || coverage.Schema != "wireless.cache.status.v1" ||
		coverage.Result.Environment != "lab" || len(coverage.Result.Devices) != 1 || coverage.Result.Devices[0].Device != "ac1" || coverage.Result.Devices[0].Answers == 0 {
		t.Fatalf("shared cache status exit %d: %s %s", code, &statusErr, &status)
	}
	// A name selector on a fixed snapshot uses the environment inventory before
	// opening an unselected controller that might have a different saved prompt.
	inventoryFile := filepath.Join(dir, "devices.yml")
	body, err := os.ReadFile(inventoryFile)
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, []byte("  - {id: ac2, name: other-ac, platform: h3c_wireless, mgmt: 198.51.100.3, site: remote}\n")...)
	if err := os.WriteFile(inventoryFile, body, 0600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(src, "198.51.100.3")
	if err := os.Mkdir(bad, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "broken.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		sel  string
		code int
	}{{"site=hq", cli.ExitOK}, {"hostname=inventory-ac", cli.ExitOK}, {"id=sw1", cli.ExitIncomplete}} {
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

func TestHistoricalCollectionStatusIncludesFailedTargets(t *testing.T) {
	dir := snapshotRoot(t)
	st, err := snapshot.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i, code := range []failure.Code{failure.CodeUnset, failure.CodeAuth} {
		host := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
		if err := st.SetStatus(t.Context(), host, cache.Status{LastAttempt: time.Now(), Failure: code}); err != nil {
			t.Fatal(err)
		}
	}
	code, out, diag := run(t, "collection", "status", "--snapshot", dir, "--format", "json")
	var doc struct {
		Result struct {
			Controllers []struct {
				Host       string
				Collection *cache.Status
			}
		}
	}
	if code != cli.ExitIncomplete || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.Controllers) != 2 || doc.Result.Controllers[0].Collection == nil || doc.Result.Controllers[1].Collection == nil || doc.Result.Controllers[1].Collection.Failure != failure.CodeAuth {
		t.Fatalf("historical receipts: %d %s %s", code, out, diag)
	}
	code, out, diag = run(t, "collection", "status", "--snapshot", dir)
	if code != cli.ExitIncomplete || !strings.Contains(out, "198.51.100.2") {
		t.Fatalf("historical receipt table: %d %s %s", code, out, diag)
	}
}

func TestSavedSummaryAndStatusOfUnobservedController(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(t.TempDir(), "wireless.yml")
	if err := os.WriteFile(settings, []byte("controllers: [{id: ac, host: 192.0.2.13}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := snapshot.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, cause := range []failure.Code{failure.CodeIncomplete, failure.CodeAuth} {
		if cause == failure.CodeAuth {
			if err := st.SetStatus(t.Context(), netip.MustParseAddr("192.0.2.13"), cache.Status{LastAttempt: time.Now(), Failure: cause}); err != nil {
				t.Fatal(err)
			}
		}
		args := []string{"--snapshot", dir, "--settings", settings, "--select", "id=ac", "--json"}
		code, out, diag := run(t, append([]string{"collection", "status"}, args...)...)
		if code != cli.ExitIncomplete || !json.Valid([]byte(out)) {
			t.Fatalf("status: %d %s %s", code, out, diag)
		}
		code, out, diag = run(t, append([]string{"summary"}, args...)...)
		var doc struct {
			Freshness struct {
				Controllers []struct {
					Failure failure.Code
					Receipt cache.Receipt
				}
			}
		}
		if code != cli.ExitIncomplete || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Freshness.Controllers) != 1 {
			t.Fatalf("summary: %d %s %s", code, out, diag)
		}
		controller := doc.Freshness.Controllers[0]
		if controller.Failure != cause || controller.Receipt.Failure != cause || controller.Receipt.Source != cache.SourceUnavailable {
			t.Fatalf("saved failure: %+v", controller)
		}
	}
}
