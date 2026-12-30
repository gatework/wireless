package cli_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/sightings"
	"github.com/gatework/wireless/internal/bootstrap"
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
	root := bootstrap.DataPath(t.TempDir())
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
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	tests := []struct {
		args []string
		code int
		want []string
	}{
		{[]string{"find", "192.0.2.10"}, cli.ExitOK, []string{"AP-1F-01", "Corp", "alice", "802.1X"}},
		{[]string{"find", "nobody-here"}, cli.ExitOK, []string{"未找到"}},
		{[]string{"client", "0200-5e10-0001"}, cli.ExitOK, []string{"授权VLAN 120", "corp-domain", "信道 44", "诊断", "利用率 82%"}},
		{[]string{"client", "0600-5e10-0002"}, cli.ExitOK, []string{"PSK+MAC", "本地管理地址，可能启用了随机 MAC", "冲突"}},
		{[]string{"ap", "AP-1F-01"}, cli.ExitOK, []string{"WA6330", "0200-5e20-0022", "终端（1"}},
		{[]string{"auth", "--method", "dot1x"}, cli.ExitOK, []string{"alice", "corp-domain"}},
		{[]string{"auth", "--vlan", "200-210"}, cli.ExitOK, []string{"staff-domain"}},
		{[]string{"conflicts", "--ip", "192.0.2.0/24"}, cli.ExitOK, []string{"192.0.2.11", "2"}},
		{[]string{"summary"}, cli.ExitOK, []string{"AC-1", "1/2", "3/64", "Corp"}},
		{[]string{"health"}, cli.ExitOK, []string{"AP 未处于 Run 状态", "TKIP"}},

		{[]string{"192.0.2.10"}, cli.ExitOK, []string{"结论", "质量"}},
		{[]string{"rf"}, cli.ExitOK, []string{"信道规划", "default-group"}},
		{[]string{"roam"}, cli.ExitOK, []string{"已跳过乒乓漫游检查", "疑似粘滞"}},
	}
	for _, tc := range tests {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			t.Parallel()
			code, out, errOut := labRun(t, home, append(tc.args, "--snapshot", id)...)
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
	src, ledger := snapshotRoot(t), t.TempDir()
	plan := func(kind, input string, flags ...string) (int, string, string) {
		args := []string{"change", "--plan", "--action", kind, input, "--cache-dir", cacheRoot(src), "--offline", "--journal", ledger}
		return run(t, append(args, flags...)...)
	}
	for _, tc := range []struct {
		kind, input, want string
		code              int
	}{
		{"kick", "192.0.2.10", "reset wlan client", cli.ExitOK},
		{"kick", "alice", "0200-5e10-0001", cli.ExitOK},
		{"kick", "0200-5e10-00ff", "在线关联", cli.ExitIncomplete},
		{"block", "０２００－５ｅ１０－００ｆｆ", "wlan static-blacklist mac-address 0200-5e10-00ff", cli.ExitOK},
		{"block", "5e10", "--all", cli.ExitIncomplete},
	} {
		code, out, diag := plan(tc.kind, tc.input)
		if code != tc.code || !strings.Contains(out, tc.want) {
			t.Fatalf("%+v: exit %d output %s %s", tc, code, out, diag)
		}
	}
	code, out, diag := plan("block", "192.0.2.10", "--json", "--save")
	var doc struct {
		Result struct {
			ID    string `json:"plan_id"`
			Save  bool
			Steps []struct {
				Step, Action, Requires string
				Rollback               []string
			}
		}
	}
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.ID) != 64 || !doc.Result.Save || len(doc.Result.Steps) != 2 {
		t.Fatalf("plan: %d %s %s", code, out, diag)
	}
	block, kick := doc.Result.Steps[0], doc.Result.Steps[1]
	if kick.Requires != block.Step || kick.Action != "kick" || len(kick.Rollback) > 0 || len(block.Rollback) == 0 {
		t.Fatal(doc)
	}
	id := doc.Result.ID
	code, out, diag = run(t, "change", "--show", id, "--journal", ledger, "--json", "--offline")
	if code != cli.ExitOK || !json.Valid([]byte(out)) || !strings.Contains(out, id) {
		t.Fatalf("show: %d %s %s", code, out, diag)
	}
	for _, tc := range []struct{ plan, confirm string }{
		{id, ""}, {id, id[:12]}, {id, strings.Repeat("0", 64)}, {id, strings.ToUpper(id)}, {id[:12], id[:12]},
	} {
		var stdout, stderr bytes.Buffer
		input := strings.NewReader(id + "\n")
		args := []string{"change", "--apply", tc.plan, "--journal", ledger}
		if tc.confirm != "" {
			args = append(args, "--confirm", tc.confirm)
		}
		code := cli.Run(t.Context(), args, cli.Env{Stdin: input, Stdout: &stdout, Stderr: &stderr, Home: t.TempDir()})
		if code != cli.ExitError || !strings.Contains(stderr.String(), "--confirm") || input.Len() != len(id)+1 {
			t.Errorf("%v: code %d, stderr %q, remaining input %d", args, code, stderr.String(), input.Len())
		}
	}
	if entries, err := os.ReadDir(bootstrap.DataPath(ledger)); err != nil || len(entries) != 1 || entries[0].Name() != "plans" {
		t.Fatalf("execution store after rejected confirmations: %v, %v", entries, err)
	}
	for _, args := range [][]string{{"change", "--apply", id, "--save"}, {"change", "--plan", "--action", "kick", "alice", "--save"}, {"kick", "alice"}, {"block", "rm", "alice"}, {"block", "del", "alice"}, {"block", "remove", "alice"}, {"block", "add", "alice"}} {
		code, out, diag = run(t, append(args, "--journal", ledger)...)
		if code == cli.ExitOK {
			t.Fatalf("accepted %v: %s %s", args, out, diag)
		}
	}
}

func TestLookupMissingJSON(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	for _, args := range [][]string{{"nobody-here"}, {"find", "nobody-here"}, {"client", "nobody-here"}} {
		code, out, _ := labRun(t, home, append(args, "--json", "--snapshot", id)...)
		if code != cli.ExitOK || !json.Valid([]byte(out)) || !strings.Contains(out, `"status":"ok"`) {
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
	home := labHome(t, "  - {id: ac1, platform: h3c_wireless, mgmt: 192.0.2.1}\n")
	id := importRuntime(t, home, root)
	code, out, diag := labRun(t, home, "client", "0200-5e10-0001", "--snapshot", id, "--json")
	var doc struct{ Result wireless.Result }
	if code != cli.ExitIncomplete || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.Sessions) != 1 {
		t.Fatalf("orphan authentication session: exit %d, sessions %d, stderr %s", code, len(doc.Result.Sessions), diag)
	}
}

func TestRun_findJSON(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	code, out, _ := labRun(t, home, "find", "alice", "--json", "--snapshot", id)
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
	home := labHome(t, ac1+ac2)
	id := importRuntime(t, home, snapshotRoot(t), "--select", "id=ac1")
	code, out, diag := labRun(t, home, "find", "alice", "--snapshot", id, "--offline", "--json")
	var doc struct {
		Status    string
		Freshness struct {
			Controllers []cache.Freshness
		}
	}
	if code != cli.ExitIncomplete || json.Unmarshal([]byte(out), &doc) != nil || doc.Status != "partial" || len(doc.Freshness.Controllers) != 2 {
		t.Fatalf("exit %d: %s %s", code, diag, out)
	}
	want := map[string]cache.Source{"ac1": cache.SourceStored, "ac2": cache.SourceUnavailable}
	for _, row := range doc.Freshness.Controllers {
		rec := row.Receipt
		source, ok := want[row.Device.ID]
		if !ok || rec == nil || rec.Device.ID != row.Device.ID || rec.Source != source || rec.Stored != (source == cache.SourceStored) {
			t.Fatalf("unexpected receipt for %s: %+v", row.Device.ID, rec)
		}
		delete(want, row.Device.ID)
	}
	code, out, diag = labRun(t, home, "summary", "--snapshot", id, "--offline", "--json")
	var summary struct {
		Result    struct{ Controllers []json.RawMessage }
		Freshness struct{ Controllers []cache.Freshness }
	}
	if code != cli.ExitIncomplete || json.Unmarshal([]byte(out), &summary) != nil ||
		len(summary.Result.Controllers) != 1 || len(summary.Freshness.Controllers) != 2 {
		t.Fatalf("partial fleet summary: exit %d, stderr %q", code, diag)
	}
	code, out, diag = labRun(t, home, "health", "--snapshot", id, "--json")
	if code != cli.ExitIncomplete || json.Unmarshal([]byte(out), &summary) != nil || len(summary.Result.Controllers) != 2 {
		t.Fatalf("partial fleet assessment: exit %d, stderr %q", code, diag)
	}
}

func TestSnapshotRejectsDirectory(t *testing.T) {
	t.Parallel()
	code, out, errOut := labRun(t, labHome(t, ac1), "find", "alice", "--snapshot", snapshotRoot(t), "--json")
	if code != cli.ExitError || !hasFailure(out, "invalid_config") || strings.TrimSpace(errOut) != "invalid_config" {
		t.Errorf("exit %d stderr %q", code, errOut)
	}
}

func TestRun_roamTimeline(t *testing.T) {
	t.Parallel()
	root := snapshotRoot(t)
	m, _ := wireless.ParseMAC("0200-5e10-0001")
	now := time.Now().UTC().Truncate(time.Minute)
	var obs []roam.Observation
	key := cache.DeviceKey(device.Device{Mgmt: netip.MustParseAddr("198.51.100.1"), Platform: h3c.Platform}, "")
	for i, ap := range []string{"AP-1F-01", "AP-1F-02", "AP-1F-01", "AP-1F-02"} {
		obs = append(obs, roam.Observation{DeviceKey: key, SSID: "Corp", At: now.Add(time.Duration(i-4) * 2 * time.Minute), Host: "198.51.100.1", MAC: m, AP: ap, Channel: 44, RSSI: 20, Online: time.Minute})
	}
	if err := sightings.Open(root, 0, nil).Append(t.Context(), obs); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run(t, "roam", "alice", "--cache-dir", cacheRoot(root))
	if code != cli.ExitOK || !strings.Contains(out, "乒乓漫游：AP-1F-01↔AP-1F-02") || !strings.Contains(out, "漫游") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	code, out, _ = run(t, "health", "--cache-dir", cacheRoot(root))
	if code != cli.ExitOK || !strings.Contains(out, "终端乒乓漫游") {
		t.Errorf("health exit %d:\n%s", code, out)
	}
	home := labHome(t, ac1)
	id := importRuntime(t, home, root)
	code, out, diag := labRun(t, home, "roam", "alice", "--snapshot", id, "--cache-dir", cacheRoot(root))
	if code != cli.ExitIncomplete || strings.Contains(out, "乒乓漫游：AP-1F-01↔AP-1F-02") || !strings.Contains(out, "没有") {
		t.Fatalf("fixed roaming history: exit %d, stdout %s, stderr %s", code, out, diag)
	}
	code, out, diag = labRun(t, home, "roam", "alice", "--snapshot", id, "--json")
	var report struct{ Result []roam.Track }
	if code != cli.ExitIncomplete || json.Unmarshal([]byte(out), &report) != nil || report.Result == nil || len(report.Result) != 0 {
		t.Fatalf("missing recorded track: exit %d, stdout %s, stderr %s", code, out, diag)
	}
	st, err := snapshot.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join("..", "..", "vendors", "h3c", "testdata", "roamtrack.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(t.Context(), capture.Capture{Host: netip.MustParseAddr("198.51.100.1"), Outputs: []capture.Output{{
		Command: h3c.RoamTrackCommand(m), Raw: strings.ReplaceAll(string(body), "5250-0012-0411", m.H3C()), RecordedAt: now,
	}}}); err != nil {
		t.Fatal(err)
	}
	withTrack := importRuntime(t, home, root)
	code, out, diag = labRun(t, home, "roam", "alice", "--snapshot", withTrack, "--json")
	if code != cli.ExitOK || withTrack == id || json.Unmarshal([]byte(out), &report) != nil || len(report.Result) != 1 ||
		report.Result[0].MAC != m || report.Result[0].Sightings != 2 {
		t.Fatalf("recorded track: exit %d, stdout %s, stderr %s", code, out, diag)
	}
	code, out, diag = labRun(t, home, "roam", "alice", "--snapshot", withTrack, "--since", "1h", "--json")
	var bounded struct {
		Result    []roam.Track
		Freshness struct {
			Roaming []struct {
				Status      string
				ObservedAt  time.Time `json:"observed_at"`
				WindowStart time.Time `json:"window_start"`
				Records     int
			}
		}
	}
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &bounded) != nil || len(bounded.Result) != 0 || len(bounded.Freshness.Roaming) != 1 {
		t.Fatalf("windowed replay: %d %s %s", code, out, diag)
	}
	proof := bounded.Freshness.Roaming[0]
	if proof.Status != "complete" || !proof.ObservedAt.Equal(now) || !proof.WindowStart.Equal(now.Add(-time.Hour)) || proof.Records != 0 {
		t.Fatalf("wrong track window: %+v", proof)
	}
	code, _, _ = labRun(t, home, "roam", "alice", "--snapshot", id, "--json")
	if code != cli.ExitIncomplete {
		t.Fatalf("old snapshot used newer observations: exit %d", code)
	}
	set, err := snapshot.OpenSet(t.Context(), filepath.Join((nboot.Env{Home: home}).EnvironmentDir("lab"), "cache"), withTrack)
	if err != nil {
		t.Fatal(err)
	}
	damageSnapshotOutput(t, set, "*roam-track*.txt")
	if code, _, diag := labRun(t, home, "summary", "--snapshot", withTrack); code != cli.ExitOK {
		t.Fatalf("summary read a station followup: exit %d, stderr %s", code, diag)
	}
	if code, _, diag := labRun(t, home, "roam", "alice", "--snapshot", withTrack); code != cli.ExitIncomplete || !strings.Contains(diag, "corrupt") {
		t.Fatalf("requested damaged track: exit %d, stderr %s", code, diag)
	}
}

func TestCacheImportOutputFailure(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	src := labExport(t, home, snapshotRoot(t))
	for _, format := range [][]string{nil, {"--json"}} {
		reader, writer := io.Pipe()
		_ = reader.Close()
		var diag bytes.Buffer
		code := cli.Run(t.Context(), append([]string{"cache", "import", src, "--environment", "lab"}, format...), cli.Env{
			Home: home, Stdout: writer, Stderr: &diag,
		})
		_ = writer.Close()
		want := io.ErrClosedPipe.Error()
		if len(format) > 0 {
			want = "operation_failed"
		}
		if code != cli.ExitIncomplete || !strings.Contains(diag.String(), want) {
			t.Errorf("flags %v: exit %d, stderr %q", format, code, diag.String())
		}
	}
}

func TestRun_cacheLifecycle(t *testing.T) {
	t.Parallel()
	src := snapshotRoot(t)
	home := labHome(t, ac1)
	env := func(args ...string) (int, string, string) {
		return labRun(t, home, args...)
	}
	if code, _, errOut := env("summary", "--offline"); code != cli.ExitIncomplete || !strings.Contains(errOut, "cache import") {
		t.Fatalf("empty cache: %d %s", code, errOut)
	}
	id := importRuntime(t, home, src)
	code, out, errOut := env("summary", "--snapshot", id)
	if code != cli.ExitOK || strings.Contains(errOut, "导入 1 台") || !strings.Contains(errOut, "数据：1 台 AC") {
		t.Fatalf("replay: %d\n%s\n%s", code, out, errOut)
	}
	if code, _, _ := env("summary", "--snapshot", id, "--live"); code != cli.ExitError {
		t.Fatal("live accepted fixed snapshot")
	}
	for _, tc := range []struct {
		args []string
		key  string
		want int
	}{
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
	if code, body, diag := env("cache", "refresh", "--offline", "--all", "--json"); code != cli.ExitError || !hasFailure(body, "invalid_arguments") || strings.TrimSpace(diag) != "invalid_arguments" {
		t.Errorf("offline forced refresh: exit %d, stdout %q, stderr %q", code, body, diag)
	}
	// No flag needed afterwards; nothing is imported again.
	code, again, errOut := env("summary", "--offline")
	// A pinned follow-up must use the same snapshot ID. A mutable cache
	// also reports expiry. Everything else must agree byte for byte.
	fixedStep := "wireless health --environment lab --snapshot " + id + " --offline"
	storedStep := "wireless health --environment lab --offline"
	expected := strings.Replace(out, fixedStep, storedStep, 1)
	if !strings.Contains(out, fixedStep) || strings.Contains(out, "证据提醒") || strings.Contains(again, "--snapshot") {
		t.Fatal("summary lost its evidence scope", out, again)
	}
	lines := strings.Split(again, "\n")
	lines = slices.DeleteFunc(lines, func(s string) bool { return strings.HasPrefix(s, "证据提醒  ") })
	if code != cli.ExitOK || strings.Join(lines, "\n") != expected || strings.Contains(errOut, "导入") {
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

	if code, _, errOut := env("summary", "--select", "id=missing", "--offline"); code != cli.ExitIncomplete {
		t.Errorf("no match: %d %s", code, errOut)
	}
	if code, _, errOut := env("fnd", "192.0.2.10"); code != cli.ExitError || !strings.Contains(errOut, "find") {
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
	home := labHome(t, ac1)
	dst := (nboot.Env{Home: home}).EnvironmentDir("lab")
	args := []string{"cache", "import", labExport(t, home, src), "--offline", "--env-file", filepath.Join(t.TempDir(), "absent"), "--json"}
	var id string
	check := func(want int, flags ...string) {
		t.Helper()
		code, out, diag := labRun(t, home, append(args, flags...)...)
		var result struct {
			Result struct {
				snapshot.ImportResult
				Snapshot string
				DryRun   bool `json:"dry_run"`
			}
		}
		if code != 0 || json.Unmarshal([]byte(out), &result) != nil || result.Result.Devices != 1 || result.Result.Updated != want ||
			result.Result.DryRun != (len(flags) > 0) || result.Result.Snapshot == "" || (id != "" && result.Result.Snapshot != id) {
			t.Fatalf("exit %d, stdout %s, stderr %s", code, out, diag)
		}
		id = result.Result.Snapshot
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
	home := labHome(t, strings.Replace(ac1, "AC-1", "inventory-alias", 1))
	id := importRuntime(t, home, snapshotRoot(t))
	for _, selector := range []string{"hostname=inventory-*", "id=ac1", "site=hq"} {
		code, _, diag := labRun(t, home, "summary", "--snapshot", id, "--select", selector, "--json")
		if code != cli.ExitOK {
			t.Fatalf("%s exit %d: %s", selector, code, diag)
		}
	}
	code, _, diag := labRun(t, home, "summary", "--snapshot", id, "--select", "unknown=x")
	if code != cli.ExitError {
		t.Fatalf("invalid selector exit %d: %s", code, diag)
	}
}

// Corrupt a published payload after import. Only selections that include
// that controller should fail. The local Wireless cache is also unusable.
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
	home := labHome(t, ac1+ac2)
	id := importRuntime(t, home, root)
	set, err := snapshot.OpenSet(t.Context(), filepath.Join((nboot.Env{Home: home}).EnvironmentDir("lab"), "cache"), id)
	if err != nil {
		t.Fatal(err)
	}
	payloads, err := filepath.Glob(filepath.Join(set.RuntimeDir(), host.String(), "*.txt"))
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
			{"--select", "198.51.100.1/32"}, {"--select", "ip=198.51.100.1-198.51.100.1"},
			{"--select", "hostname=AC-1"}, {"--exclude", "198.51.100.2"}, {"--exclude", "hostname=AC-2"}, {"--exclude", "hostname=other"},
		} {
			args := []string{command, "--snapshot", id, "--cache-dir", active, "--env-file", filepath.Join(active, "absent"), "--json"}
			code, out, diag := labRun(t, home, append(args, selector...)...)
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
	if code, _, diag := labRun(t, home, "summary", "--snapshot", id, "--select", host.String()); code != cli.ExitIncomplete || !strings.Contains(diag, "corrupt") {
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
	src := labExport(t, home, snapshotRoot(t))
	var id string
	importSource := func(want int, flags ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		args := []string{"cache", "import", src, "--environment", "lab", "--offline", "--json"}
		code := cli.Run(t.Context(), append(args, flags...), cli.Env{Home: home, Stdout: &out, Stderr: &diag})
		var doc struct {
			Result struct {
				snapshot.ImportResult
				Snapshot string
			}
		}
		if code != cli.ExitOK || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Result.Updated != want || doc.Result.Devices != 1 {
			t.Fatalf("import exit %d: %s %s", code, diag.String(), out.String())
		}
		id = doc.Result.Snapshot
	}
	importSource(1, "--dry-run")
	env := nboot.Env{Home: home}
	if _, err := os.Stat(env.EnvironmentDir("lab")); !os.IsNotExist(err) {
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
	st, err := snapshot.OpenDevice(filepath.Join(env.EnvironmentDir("lab"), "cache"), d)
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
		got := cli.Run(t.Context(), []string{"summary", "--environment", "lab", "--snapshot", id, "--select", tc.sel, "--json"}, cli.Env{Home: home, Stdout: &out, Stderr: &diag})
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

func TestLocalControllerSelectionBeforeReadingEvidence(t *testing.T) {
	t.Parallel()
	root := snapshotRoot(t)
	cfg := filepath.Join(t.TempDir(), "wireless.yml")
	body := "controllers:\n  - {id: first, host: 198.51.100.1, name: inventory-one, site: hq, model: WX, role: wlc, labels: {state: active}}\n  - {id: second, host: 198.51.100.2, name: inventory-two, site: hq, model: WX, role: wlc, labels: {state: maintenance}}\n"
	if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "198.51.100.2")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--offline", "--settings", cfg, "--cache-dir", cacheRoot(root), "--select", "site=hq,model=WX,role=wlc", "--exclude", "label:state=maintenance", "--json"}
	for _, query := range [][]string{{"find", "alice"}, {"status"}} {
		code, out, diag := run(t, append(query, args...)...)
		if code != cli.ExitOK || !strings.Contains(out, "198.51.100.1") || strings.Contains(out, "198.51.100.2") {
			t.Fatalf("query %v returned %d, %s, %s", query, code, out, diag)
		}
	}
	code, out, _ := run(t, append([]string{"find", "alice", "--exclude", "hostname=AC-1"}, args...)...)
	if code == cli.ExitOK || strings.Contains(out, "alice") {
		t.Fatalf("excluded observed alias returned %d, %s", code, out)
	}
}

func TestRoamReplaysEachAssociatedController(t *testing.T) {
	t.Parallel()
	root := snapshotRoot(t)
	st, err := snapshot.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	first, found, err := st.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
	if err != nil || !found {
		t.Fatal(err)
	}
	second := first
	second.Host = netip.MustParseAddr("198.51.100.2")
	second.Prompt = "<AC-2>"
	if err = st.Save(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	raw, err := os.ReadFile(filepath.Join("..", "..", "vendors", "h3c", "testdata", "roamtrack.txt"))
	if err != nil {
		t.Fatal(err)
	}
	writeTrack := func(c capture.Capture, ap string) {
		t.Helper()
		// The fixture has no zone. The lab reads its controller timestamps in time.Local.
		observed := time.Date(2016, 6, 14, 11, 13, 0, 0, time.Local)
		c.Outputs = []capture.Output{{Command: h3c.RoamTrackCommand(mac), RecordedAt: observed, Raw: strings.NewReplacer("ap1", ap, "5250-0012-0411", mac.H3C()).Replace(string(raw))}}
		if _, e := st.Merge(t.Context(), c); e != nil {
			t.Fatal(e)
		}
	}
	home := labHome(t, ac1+ac2)
	check := func(id string, codeWant, n int) {
		t.Helper()
		code, out, diag := labRun(t, home, "roam", "alice", "--snapshot", id, "--since", "24h", "--json")
		var doc struct {
			Result    []roam.Track
			Freshness struct {
				Roaming []struct{ Controller, Status string }
			}
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil || code != codeWant || len(doc.Result) != n || len(doc.Freshness.Roaming) != 2 {
			t.Fatalf("roam %d %s %s: %v", code, out, diag, err)
		}
		got := map[string]bool{}
		for _, tr := range doc.Result {
			got[tr.ReportedBy] = true
		}
		if !got[first.Host.String()] || got[second.Host.String()] != (n == 2) {
			t.Fatalf("wrong reporting controllers %v", got)
		}
	}
	writeTrack(first, "AC-A-AP")
	partial := importRuntime(t, home, root)
	check(partial, cli.ExitIncomplete, 1)
	writeTrack(second, "AC-B-AP")
	check(importRuntime(t, home, root), cli.ExitOK, 2)
	check(partial, cli.ExitIncomplete, 1)
}

func TestAPLimitMatchesMachineAndHumanOutput(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	for _, format := range [][]string{nil, {"--json"}} {
		args := append([]string{"ap", "--offline", "--snapshot", id, "--limit", "1"}, format...)
		code, out, diag := labRun(t, home, args...)
		if code != cli.ExitOK || !strings.Contains(out, "AP-2F-01") || strings.Contains(out, "AP-1F-01") {
			t.Fatalf("format %v: exit %d, out %s, diagnostics %s", format, code, out, diag)
		}
	}
	code, all, diag := labRun(t, home, "ap", "--offline", "--snapshot", id, "--json", "--limit", "0")
	if code != cli.ExitOK || !strings.Contains(all, "AP-1F-01") || strings.Index(all, "AP-2F-01") > strings.Index(all, "AP-1F-01") {
		t.Fatalf("all rows: %s %s", all, diag)
	}
}

func hasFailure(body, reason string) bool {
	var doc struct {
		Result json.RawMessage
		Issues []struct{ Code string }
	}
	return json.Unmarshal([]byte(body), &doc) == nil && string(doc.Result) == "null" && len(doc.Issues) > 0 && doc.Issues[0].Code == reason
}

// cacheRoot returns the configured root for a materialized fixture directory.
func cacheRoot(path string) string {
	if bootstrap.DataPath(path) == path {
		return path
	}
	return filepath.Dir(path)
}
