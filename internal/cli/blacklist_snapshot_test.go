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
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

const blacklistSecret = "synthetic-private-key"
const blacklistMAC = "02:00:5e:10:00:01"

func blacklistExport(t *testing.T, first, second string) string {
	t.Helper()
	root := bootstrap.DataPath(t.TempDir())
	for i, body := range []string{first, second} {
		host := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
		raw := "#\n" + body + "\n#\nradius scheme corp\n key authentication cipher " + blacklistSecret + "\n#\nreturn"
		c := capture.Capture{Host: host, Prompt: "<saved-name>", Outputs: []capture.Output{
			{Command: h3c.CommandConfiguration, Raw: raw, RecordedAt: time.Now()},
		}}
		if err := snapshot.WriteDir(t.Context(), filepath.Join(root, host.String()), c); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

type blacklistDocument struct {
	Result struct {
		Controllers       int
		Answered, Unknown []string
		Entries, Absent   map[string][]string
	}
	Freshness struct{ Mode string }
}

func readBlacklist(t *testing.T, home string, env, flags []string, want int) blacklistDocument {
	t.Helper()
	var out, diag bytes.Buffer
	args := append([]string{"block", "list", "--environment", "lab", "--format", "json", "--env-file", filepath.Join(home, "absent.env")}, flags...)
	code := cli.Run(t.Context(), args, cli.Env{Home: home, Environ: env, Stdout: &out, Stderr: &diag})
	if strings.Contains(out.String()+diag.String(), blacklistSecret) {
		t.Fatal("blacklist report contains a credential")
	}
	var doc blacklistDocument
	if code != want || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Freshness.Mode != "offline" {
		t.Fatalf("exit %d, stdout %s, stderr %s", code, &out, &diag)
	}
	return doc
}

func TestBlacklistStoredCoverage(t *testing.T) {
	t.Parallel()
	const ac3 = "  - {id: ac3, name: AC-3, platform: h3c_wireless, mgmt: 198.51.100.3}\n"
	const row = " wlan static-blacklist mac-address "
	home := labHome(t, ac1+ac2+ac3)
	members := []string{"--select", "198.51.100.1", "--select", "198.51.100.2"}
	pinned := importRuntime(t, home, blacklistExport(t, row+blacklistMAC, " sysname AC2"), members...)
	importRuntime(t, home, blacklistExport(t, row+blacklistSecret, row+blacklistMAC), members...)

	// The environment's pinned set takes precedence over both active caches.
	env := []string{"WIRELESS_SNAPSHOT=" + pinned, "WIRELESS_CACHE=" + t.TempDir()}
	r := readBlacklist(t, home, env, []string{"--cache-dir", t.TempDir()}, cli.ExitIncomplete).Result
	if r.Controllers != 3 || !slices.Equal(r.Answered, []string{"ac1", "ac2"}) || !slices.Equal(r.Unknown, []string{"ac3"}) ||
		!slices.Equal(r.Entries[blacklistMAC], []string{"ac1"}) || !slices.Equal(r.Absent[blacklistMAC], []string{"ac2"}) {
		t.Fatalf("fixed coverage %+v", r)
	}

	// The mutable environment cache contains a newer, malformed answer on ac1.
	r = readBlacklist(t, home, nil, []string{"--exclude", "id=ac3"}, cli.ExitIncomplete).Result
	if r.Controllers != 2 || !slices.Equal(r.Answered, []string{"ac2"}) || !slices.Equal(r.Unknown, []string{"ac1"}) ||
		!slices.Equal(r.Entries[blacklistMAC], []string{"ac2"}) || len(r.Absent[blacklistMAC]) != 0 {
		t.Fatalf("active coverage %+v", r)
	}
	r = readBlacklist(t, home, []string{"WIRELESS_SNAPSHOT=overridden"}, []string{"--snapshot", pinned, "--select", "site=hq"}, cli.ExitOK).Result
	if r.Controllers != 1 || !slices.Equal(r.Answered, []string{"ac1"}) || len(r.Unknown) != 0 || len(r.Entries[blacklistMAC]) != 1 {
		t.Fatalf("selected coverage %+v", r)
	}
	code, out, diag := labRun(t, home, "block", "list", "--snapshot", pinned, "--format", "text")
	if code != cli.ExitIncomplete || !strings.Contains(out, "已取得 2/3") || !strings.Contains(out, "确认缺失 1 台，未知 1 台") || strings.Contains(out+diag, blacklistSecret) {
		t.Fatalf("text coverage: exit %d, stdout %s, stderr %s", code, out, diag)
	}
}

func TestBlacklistCorruptSnapshotMember(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	id := importRuntime(t, home, blacklistExport(t, "wlan static-blacklist mac-address "+blacklistMAC, " sysname AC2"))
	set, err := snapshot.OpenSet(t.Context(), filepath.Join((nboot.Env{Home: home}).EnvironmentDir("lab"), "cache"), id)
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(set.RuntimeDir(), "198.51.100.2", "*.txt"))
	if err != nil || len(files) != 1 {
		t.Fatal("missing synthetic configuration output")
	}
	if err := os.WriteFile(files[0], []byte(blacklistSecret), 0600); err != nil {
		t.Fatal(err)
	}
	r := readBlacklist(t, home, nil, []string{"--snapshot", id}, cli.ExitIncomplete).Result
	if !slices.Equal(r.Answered, []string{"ac1"}) || !slices.Equal(r.Unknown, []string{"ac2"}) || len(r.Absent[blacklistMAC]) != 0 {
		t.Fatalf("corrupt member coverage %+v", r)
	}
}

func TestBlacklistConfiguredOfflineCache(t *testing.T) {
	t.Parallel()
	root := blacklistExport(t, "wlan static-blacklist mac-address "+blacklistMAC, " sysname AC2")
	other := blacklistExport(t, " sysname AC1", " sysname AC2")
	settings := filepath.Join(t.TempDir(), "wireless.yml")
	if err := os.WriteFile(settings, []byte("cache: {refresh: offline, dir: missing}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		flags []string
		count int
	}{
		{nil, 1},
		{[]string{"--cache-dir", cacheRoot(other)}, 0},
	} {
		var out, diag bytes.Buffer
		args := []string{"block", "list", "--settings", settings, "--select", "198.51.100.1", "--json"}
		code := cli.Run(t.Context(), append(args, tt.flags...), cli.Env{
			Home: t.TempDir(), Environ: []string{"WIRELESS_CACHE=" + cacheRoot(root)}, Stdout: &out, Stderr: &diag,
		})
		var doc blacklistDocument
		if code != cli.ExitOK || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Freshness.Mode != "offline" ||
			!slices.Equal(doc.Result.Answered, []string{"198.51.100.1"}) || len(doc.Result.Entries) != tt.count {
			t.Fatalf("flags %v: exit %d, stdout %s, stderr %s", tt.flags, code, &out, &diag)
		}
	}
}
