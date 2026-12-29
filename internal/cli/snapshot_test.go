package cli_test

import (
	"bytes"
	"encoding/json"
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
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

const ac1 = "  - {id: ac1, name: AC-1, platform: h3c_wireless, mgmt: 198.51.100.1, site: hq}\n"
const ac2 = "  - {id: ac2, name: AC-2, platform: h3c_wireless, mgmt: 198.51.100.2, site: branch}\n"

func labHome(t *testing.T, devices string) string {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lab.yml"), []byte("inventory: devices.yml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "devices.yml"), []byte("devices:\n"+devices), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

func labRun(t *testing.T, home string, args ...string) (int, string, string) {
	t.Helper()
	var out, diag bytes.Buffer
	code := cli.Run(t.Context(), append(args, "--environment", "lab"), cli.Env{
		Home: home, Environ: []string{}, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &diag,
	})
	return code, out.String(), diag.String()
}

func runtimeExport(t *testing.T, src, env string, inv *device.Inventory) string {
	t.Helper()
	dirs, err := snapshot.List(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) == 0 {
		return src
	}
	dest := t.TempDir()
	for _, dir := range dirs {
		c, err := snapshot.ReadDir(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		d, ok := inv.ByAddr(c.Host)
		if !ok {
			continue
		}
		for i, o := range c.Outputs {
			if o.RecordedAt.IsZero() && o.OK() {
				c.Outputs[i].RecordedAt = time.Unix(1700000000, 0)
			}
		}
		if err := snapshot.WriteExport(t.Context(), filepath.Join(dest, d.Mgmt.String()), env, d, c); err != nil {
			t.Fatal(err)
		}
	}
	return dest
}

func labExport(t *testing.T, home, src string) string {
	t.Helper()
	inv, err := inventory.ReadFile(t.Context(), filepath.Join(home, ".gatework", "environments", "devices.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return runtimeExport(t, src, "lab", inv)
}

func importRuntime(t *testing.T, home, src string, selection ...string) string {
	t.Helper()
	src = labExport(t, home, src)
	args := append([]string{"cache", "import", src, "--json"}, selection...)
	code, out, diag := labRun(t, home, args...)
	var doc struct {
		Result struct{ Snapshot evidence.Digest }
	}
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || !doc.Result.Snapshot.Valid() {
		t.Fatalf("import: exit %d, stdout %s, stderr %s", code, out, diag)
	}
	return string(doc.Result.Snapshot)
}

func TestFindScopeAndSnapshotManifest(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	code, out, diag := labRun(t, home, "snapshot", "list", "--json")
	var list struct{ Result []string }
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &list) != nil || len(list.Result) != 1 || list.Result[0] != id {
		t.Fatalf("list: exit %d, stdout %s, stderr %s", code, out, diag)
	}
	code, out, diag = labRun(t, home, "snapshot", "show", id, "--json")
	var shown struct{ Result snapshot.Manifest }
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &shown) != nil || len(shown.Result.Members) != 1 {
		t.Fatalf("show: exit %d, stdout %s, stderr %s", code, out, diag)
	}
	member := shown.Result.Members[0]
	if shown.Result.Kind != "runtime" || shown.Result.Environment != "lab" || member.Device.ID != "ac1" || member.Status != "available" ||
		!member.Digest.Valid() || member.ObservedAt.IsZero() {
		t.Fatalf("runtime manifest = %+v", shown.Result)
	}
	// Both sources must request the AP evidence that supplies the match.
	for _, mode := range [][]string{{"--snapshot", id}, {"--offline"}} {
		code, out, diag := labRun(t, home, append([]string{"find", "AP-1F-01", "--json"}, mode...)...)
		var doc struct {
			Result    wireless.Result
			Freshness struct{ Controllers []cache.Freshness }
		}
		if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.APs) != 1 || len(doc.Freshness.Controllers) != 1 {
			t.Fatalf("find %v: exit %d, stdout %s, stderr %s", mode, code, out, diag)
		}
		rec := doc.Freshness.Controllers[0].Receipt
		coverage := map[evidence.Dimension]evidence.Status{}
		if rec != nil {
			for _, d := range rec.Dimensions {
				coverage[d.Dimension] = d.Status
			}
		}
		for _, dim := range []evidence.Dimension{wireless.DimensionAccessPoints, wireless.DimensionConflicts, wireless.DimensionBlocked} {
			if coverage[dim] != evidence.StatusComplete {
				t.Errorf("find %v: %s = %s", mode, dim, coverage[dim])
			}
		}
		for _, dim := range []evidence.Dimension{wireless.DimensionBSS, wireless.DimensionConfiguration} {
			if _, loaded := coverage[dim]; loaded {
				t.Errorf("find %v requested %s", mode, dim)
			}
		}
	}
}

func TestPartialImportKeepsMemberAndQueryEvidence(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	src := snapshotRoot(t)
	host := netip.MustParseAddr("198.51.100.2")
	if err := snapshot.WriteDir(t.Context(), filepath.Join(src, host.String()), capture.Capture{
		Host: host, Outputs: []capture.Output{{Command: h3c.CommandClients, Failure: failure.CodeTimeout}},
	}); err != nil {
		t.Fatal(err)
	}
	code, out, diag := labRun(t, home, "cache", "import", labExport(t, home, src), "--json")
	var imported struct {
		Result struct{ Snapshot evidence.Digest }
	}
	if code == cli.ExitOK || json.Unmarshal([]byte(out), &imported) != nil || !imported.Result.Snapshot.Valid() {
		t.Fatalf("partial import: exit %d, stdout %s, stderr %s", code, out, diag)
	}
	id := string(imported.Result.Snapshot)
	code, out, diag = labRun(t, home, "snapshot", "show", id, "--json")
	var shown struct{ Result snapshot.Manifest }
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &shown) != nil || len(shown.Result.Members) != 2 {
		t.Fatalf("partial manifest: exit %d, stdout %s, stderr %s", code, out, diag)
	}
	status := map[string]string{}
	for _, m := range shown.Result.Members {
		status[m.Device.ID] = m.Status
	}
	if status["ac1"] != "available" || status["ac2"] != "partial" {
		t.Fatalf("manifest members = %v", status)
	}
	code, out, diag = labRun(t, home, "find", "alice", "--snapshot", id, "--json")
	var doc struct {
		Result    wireless.Result
		Freshness struct{ Controllers []cache.Freshness }
	}
	if json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.Clients) != 1 || len(doc.Freshness.Controllers) != 2 {
		t.Fatalf("partial query: exit %d, stdout %s, stderr %s", code, out, diag)
	}
	for _, row := range doc.Freshness.Controllers {
		if row.Receipt != nil && row.Receipt.Device.ID == "ac2" {
			for _, dim := range row.Receipt.Dimensions {
				if dim.Dimension == wireless.DimensionClients && dim.Status == evidence.StatusFailed &&
					len(dim.Commands) == 1 && dim.Commands[0].Failure == failure.CodeTimeout {
					return
				}
			}
		}
	}
	t.Fatal("query omitted the second controller's client failure")
}

func TestHelpUsesEnvironmentSnapshotExamples(t *testing.T) {
	t.Parallel()
	code, out, diag := run(t, "--help")
	if code != cli.ExitOK {
		t.Fatal(diag)
	}
	for _, want := range []string{
		"wireless cache import ./captures --environment lab",
		"wireless snapshot list --environment lab",
		"wireless snapshot show ID --environment lab",
		"wireless summary --environment lab --snapshot ID",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("root help lacks %q", want)
		}
	}
	for command, want := range map[string]string{
		"health": "--fail-on high",
		"watch":  "30s",
		"rf":     "6g",
	} {
		code, out, diag := run(t, command, "--help")
		if code != cli.ExitOK || !strings.Contains(out, "--select site=hq") || !strings.Contains(out, want) || strings.Contains(out, " -c ") {
			t.Errorf("%s help: exit %d, stdout %s, stderr %s", command, code, out, diag)
		}
	}
}

// A broken AP body is outside auth's read set, but an authentication body
// still has to pass its sidecar's integrity check.
func TestAuthSnapshotReadsOnlyAuthenticationEvidence(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	env := nboot.Env{Home: home}
	set, err := snapshot.OpenSet(t.Context(), filepath.Join(env.EnvironmentDir("lab"), "cache"), id)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"auth", "--snapshot", id, "--json"}
	code, baseline, diag := labRun(t, home, args...)
	if code != cli.ExitOK {
		t.Fatalf("initial auth: %d %s", code, diag)
	}
	type document struct {
		Result    json.RawMessage
		Freshness json.RawMessage
	}
	var want document
	if err := json.Unmarshal([]byte(baseline), &want); err != nil {
		t.Fatal(err)
	}
	damageSnapshotOutput(t, set, "*display-wlan-ap-all-verbose.txt")
	code, out, diag := labRun(t, home, args...)
	var got document
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &got) != nil || !bytes.Equal(got.Result, want.Result) || !bytes.Equal(got.Freshness, want.Freshness) {
		t.Fatalf("unrelated body affected authentication: %d %s", code, diag)
	}
	damageSnapshotOutput(t, set, "*display-dot1x-connection.txt")
	if code, out, diag = labRun(t, home, args...); code != cli.ExitIncomplete || !hasFailure(out, "operation_failed") || strings.TrimSpace(diag) != "operation_failed" {
		t.Fatalf("requested body: %d %s", code, diag)
	}
}

func damageSnapshotOutput(t *testing.T, set *snapshot.Set, pattern string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(set.RuntimeDir(), "198.51.100.1", pattern))
	if err != nil || len(files) != 1 {
		t.Fatalf("fixture %s: %v %v", pattern, files, err)
	}
	if err := os.WriteFile(files[0], []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
}

// A valid export directory can belong to a different publication. Pinned
// queries take their members and command receipts from the selected manifest.
func TestFixedSnapshotUsesPublishedMembers(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	id := importRuntime(t, home, snapshotRoot(t), "--select", "id=ac1")
	set, err := snapshot.OpenSet(t.Context(), filepath.Join((nboot.Env{Home: home}).EnvironmentDir("lab"), "cache"), id)
	if err != nil {
		t.Fatal(err)
	}
	host := netip.MustParseAddr("198.51.100.1")
	original, err := set.ReadCommands(t.Context(), host, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Include a locally readable directory for an inventory device left out
	// of the import, and a mutable refresh record beside the published files.
	unpublished := original
	unpublished.Host = netip.MustParseAddr("198.51.100.2")
	if err := snapshot.WriteDir(t.Context(), filepath.Join(set.RuntimeDir(), unpublished.Host.String()), unpublished); err != nil {
		t.Fatal(err)
	}
	st, err := snapshot.Open(set.RuntimeDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetStatus(t.Context(), host, cache.Status{LastAttempt: original.RecordedAt()}); err != nil {
		t.Fatal(err)
	}
	code, out, diag := labRun(t, home, "status", "--snapshot", id, "--json")
	var status struct {
		Result struct {
			Controllers []struct {
				Host    string
				Refresh *cache.Status
				Windows []cache.Window
			}
		}
		Freshness struct{ Controllers []cache.Freshness }
	}
	if code != cli.ExitIncomplete || json.Unmarshal([]byte(out), &status) != nil || len(status.Result.Controllers) != 2 || status.Result.Controllers[1].Host != "198.51.100.2" ||
		status.Result.Controllers[0].Host != host.String() || status.Result.Controllers[0].Refresh != nil || len(status.Freshness.Controllers) != 2 {
		t.Fatalf("published scope: exit %d, stdout %s, stderr %s", code, out, diag)
	}
	for _, row := range status.Result.Controllers {
		if len(row.Windows) != 0 {
			t.Fatal("fixed status must not include mutable refresh windows")
		}
	}
	for _, row := range status.Freshness.Controllers {
		for _, w := range row.Windows {
			if w.Age != "" {
				t.Fatalf("fixed observation contained wall-clock age: %v", w)
			}
		}
	}
	missing := status.Freshness.Controllers[1].Receipt
	if missing == nil || missing.Device.ID != "ac2" || missing.Source != cache.SourceUnavailable || missing.Stored {
		t.Fatalf("missing member receipt %+v", missing)
	}

	for i := range original.Outputs {
		if original.Outputs[i].Command == h3c.CommandDot1X {
			original.Outputs[i].Raw = "Total connections: 0\n"
		}
	}
	if err := snapshot.WriteDir(t.Context(), filepath.Join(set.RuntimeDir(), host.String()), original); err != nil {
		t.Fatal(err)
	}
	for _, query := range [][]string{{"auth"}, {"summary"}, {"client", "0200-5e10-0001"}} {
		code, out, diag := labRun(t, home, append(query, "--snapshot", id, "--select", "id=ac1", "--json")...)
		if code != cli.ExitIncomplete || !hasFailure(out, "operation_failed") || strings.TrimSpace(diag) != "operation_failed" {
			t.Fatalf("%v with replacement capture: exit %d, stdout %s, stderr %s", query, code, out, diag)
		}
	}
}

func TestOperatorSnapshotScope(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2+"  - {id: leaf, platform: cisco_nxos, mgmt: 198.51.100.3}\n")
	layout := nboot.Env{App: "wireless", Home: home}
	cacheDir := filepath.Join(layout.EnvironmentDir("lab"), "cache")
	src := snapshotRoot(t)
	ac := device.Device{ID: "ac1", Mgmt: netip.MustParseAddr("198.51.100.1"), Platform: h3c.Platform}
	leaf := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("198.51.100.3"), Platform: "cisco_nxos"}
	for _, tc := range []struct{ addr, cmd string }{{"198.51.100.2", h3c.CommandClients}, {"198.51.100.3", "show version"}} {
		host := netip.MustParseAddr(tc.addr)
		if err := snapshot.WriteDir(t.Context(), filepath.Join(src, tc.addr), capture.Capture{
			Host: host, Outputs: []capture.Output{{Command: tc.cmd, Failure: failure.CodeTimeout}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	publish := func(source, env string, members ...device.Device) string {
		t.Helper()
		inv, _ := device.New(members)
		_, set, err := snapshot.ImportSet(t.Context(), cacheDir, env, inv, runtimeExport(t, source, env, inv), false)
		if set == nil {
			t.Fatalf("import: %v", err)
		}
		return set.ID
	}
	run := func(name string, args ...string) (code int, out string) {
		t.Helper()
		var result, diag bytes.Buffer
		code = cli.Run(t.Context(), append(args, "--json"), cli.Env{
			OperatorEnvironment: name, Home: home, Stdin: strings.NewReader(""), Stdout: &result, Stderr: &diag,
		})
		return code, result.String()
	}
	partial := publish(src, "lab", ac, device.Device{ID: "ac2", Mgmt: netip.MustParseAddr("198.51.100.2"), Platform: h3c.Platform})
	foreign := publish(src, "lab", leaf)
	mixed := publish(src, "lab", ac, leaf)
	other := publish(src, "other", ac)
	backups := t.TempDir()
	if err := os.WriteFile(filepath.Join(backups, "ac-198.51.100.1.txt"), []byte("sysname AC-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config := publish(backups, "lab", ac)
	reassigned := ac
	reassigned.ID = "former-controller"
	old := publish(src, "lab", reassigned)
	code, out := run("lab", "snapshot", "list")
	var listed struct{ Result []string }
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &listed) != nil || !slices.Equal(listed.Result, []string{partial}) {
		t.Fatalf("snapshot list %d: %s", code, out)
	}
	code, out = run("lab", "snapshot", "show", partial)
	var shown struct{ Result snapshot.Manifest }
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &shown) != nil || len(shown.Result.Members) != 2 {
		t.Fatalf("snapshot show %d: %s", code, out)
	}
	member := shown.Result.Members[0]
	if member.ObservedAt.IsZero() || member.TimeBasis != "" || shown.Result.Members[1].Status != "partial" || !shown.Result.Members[1].ObservedAt.IsZero() {
		t.Fatalf("lost mixed completeness or time basis: %+v", shown.Result)
	}
	for _, id := range []string{foreign, mixed, other, old, config} {
		for _, args := range [][]string{{"snapshot", "show", id}, {"find", "alice", "--snapshot", id}} {
			if code, out := run("lab", args...); code == cli.ExitOK || strings.Contains(out, "alice") {
				t.Fatalf("used foreign evidence for %v: exit %d, %s", args, code, out)
			}
		}
	}
	if err := os.WriteFile(layout.ConfigPath(), []byte("environment: lab\nsnapshot: "+foreign+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, out := run("lab", "find", "alice"); code == cli.ExitOK || strings.Contains(out, "alice") {
		t.Fatalf("used foreign settings pin: %d %s", code, out)
	}
}

func TestSavedSummaryAndStatusOfUnobservedController(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	for _, op := range []string{"summary", "status"} {
		code, out, diag := labRun(t, home, op, "--select", "id=ac1", "--json")
		if code != cli.ExitIncomplete || !json.Valid([]byte(out)) || !strings.Contains(out, "198.51.100.1") {
			t.Errorf("missing controller in %s: %d %s%s", op, code, out, diag)
		}
	}
}

func TestStatusIncludesLastFailedAttemptWithoutCapture(t *testing.T) {
	t.Parallel()
	dir := snapshotRoot(t)
	st, err := snapshot.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	host := netip.MustParseAddr("198.51.100.2")
	at := time.Now().UTC().Truncate(time.Second)
	if err := st.SetStatus(t.Context(), host, cache.Status{LastAttempt: at, Failure: failure.CodeAuth}); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"text", "json"} {
		var out, diag bytes.Buffer
		args := []string{"status", "--no-settings"}
		if format == "json" {
			args = append(args, "--json")
		}
		code := cli.Run(t.Context(), args, cli.Env{Home: t.TempDir(), Environ: []string{"WIRELESS_CACHE=" + cacheRoot(dir)}, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &diag})
		if code != cli.ExitIncomplete || !strings.Contains(out.String(), host.String()) {
			t.Fatalf("%s status %d %s %s", format, code, &out, &diag)
		}
		if format == "json" {
			var doc struct {
				Result struct {
					Controllers []struct {
						Host    string
						Refresh *cache.Status
					}
				}
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Result.Controllers) != 2 {
				t.Fatalf("status JSON %v %s", err, &out)
			}
			row := doc.Result.Controllers[1]
			if row.Host != host.String() || row.Refresh == nil || row.Refresh.Failure != failure.CodeAuth || !row.Refresh.LastAttempt.Equal(at) {
				t.Fatalf("status row = %+v", row)
			}
		}
	}
}

func TestManagedLinkedSettingsUseRequestEnvironment(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "gatework.yml"), []byte("layout_version: 4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_ENVIRONMENT", "")
	dir := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		"environment.yml": "inventory: inventory.yml\ncollect: {parallel: 2}\n",
		"inventory.yml":   "devices: [{id: ac, mgmt: 192.0.2.1, platform: h3c_wireless}]\n",
		"wireless.yml":    "{}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, bound := range []string{"", "lab"} {
		var out, diag bytes.Buffer
		args := []string{"settings", "show", "--environment=lab", "--json"}
		code := cli.RunOperatorEnvironment(t.Context(), bound, args, &out, &diag)
		var doc struct{ Result struct{ Path string } }
		if code != 0 || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Result.Path != filepath.Join(dir, "wireless.yml") {
			t.Fatalf("bound %q selected %q, exit %d: %s %s", bound, doc.Result.Path, code, &out, &diag)
		}
	}
	if os.Getenv("GATEWORK_ENVIRONMENT") != "" {
		t.Fatal("operation changed process environment")
	}
}
