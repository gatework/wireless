package cli_test

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"

	"github.com/gatework/wireless/internal/cli"
)

func TestControllerRoamTrackReplayAndReuse(t *testing.T) {
	root := snapshotRoot(t)
	s, err := snapshot.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	host := netip.MustParseAddr("198.51.100.1")
	c, _, err := s.Load(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	at := c.Outputs[0].RecordedAt
	body, err := os.ReadFile(filepath.Join("..", "..", "vendors", "h3c", "testdata", "roamtrack.txt"))
	if err != nil {
		t.Fatal(err)
	}
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	c.Outputs = append(c.Outputs, capture.Output{Command: h3c.RoamTrackCommand(mac), Raw: string(body), RecordedAt: at})
	if err := s.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	settings := filepath.Join(home, "wireless.yml")
	if err := os.WriteFile(settings, []byte("controllers: [{host: 198.51.100.1}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flags  []string
		reused bool
	}{
		{[]string{"--snapshot", root}, false},
		{[]string{"--collection-dir", root, "--collect", "--max-age", "5m"}, true},
	} {
		var out, diag bytes.Buffer
		env := cli.Env{Home: home, Stdout: &out, Stderr: &diag, Now: func() time.Time { return at.Add(time.Minute) }}
		args := append([]string{"roam", "alice", "--json", "--settings", settings}, tc.flags...)
		code := cli.Run(t.Context(), args, env)
		var doc struct {
			Result    []roam.Track
			Freshness struct {
				Supplemental []cache.Receipt `json:"supplemental_receipts"`
			}
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != cli.ExitOK || len(doc.Result) != 1 || doc.Result[0].Sightings != 2 {
			t.Fatalf("%v: exit %d, track %v, stderr %q, JSON error %v", tc.flags, code, doc.Result, &diag, err)
		}
		if tc.reused && (len(doc.Freshness.Supplemental) != 1 || doc.Freshness.Supplemental[0].Source != cache.SourceReused) {
			t.Fatalf("controller history reuse receipt: %+v", doc.Freshness.Supplemental)
		}
	}
}

func TestSnapshotQueryLeavesWorkingCollectionUntouched(t *testing.T) {
	home, source := t.TempDir(), snapshotRoot(t)
	var out, diag bytes.Buffer
	env := cli.Env{Home: home, Stdout: &out, Stderr: &diag}
	if code := cli.Run(t.Context(), []string{"locate", "alice", "--snapshot", source}, env); code != cli.ExitOK || !strings.Contains(out.String(), "alice") {
		t.Fatalf("exit %d: %s %s", code, &out, &diag)
	}
	if _, err := os.Stat(filepath.Join(home, ".local", "share", "gatework", "wireless", "latest")); !os.IsNotExist(err) {
		t.Fatalf("snapshot query created or altered working collection: %v", err)
	}
	out.Reset()
	diag.Reset()
	if code := cli.Run(t.Context(), []string{"locate", "alice"}, env); code != cli.ExitIncomplete || strings.Contains(out.String(), "alice") {
		t.Fatalf("query without import: exit %d, %q, %q", code, &out, &diag)
	}
}

func TestRetiredOperationCannotFallThroughToLookup(t *testing.T) {
	for _, tc := range []struct {
		arg  []string
		next string
	}{
		{[]string{"find", "alice"}, "locate"},
		{[]string{"kick", "alice", "--yes"}, "client disconnect"},
		{[]string{"cache", "refresh"}, "collect"},
		{[]string{"status"}, "collection status"},
		{[]string{"summary", "--online"}, "--collect"},
	} {
		code, out, diag := run(t, tc.arg...)
		if code != cli.ExitError || out != "" || !strings.Contains(diag, tc.next) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tc.arg, code, out, diag)
		}
	}
}

func TestStaticBlacklistReadsRunningConfiguration(t *testing.T) {
	t.Parallel()
	root := snapshotRoot(t)
	store, err := snapshot.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	c, ok, err := store.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
	if err != nil || !ok {
		t.Fatalf("read fixture: %v", err)
	}
	for i, o := range c.Outputs {
		if o.Command == h3c.CommandConfiguration {
			c.Outputs[i].Raw = strings.Replace(o.Raw, "#", "\n wlan static-blacklist mac-address 0200-5e10-0001\n#\nwlan static-blacklist mac-address 0200-5e10-0002\n#", 1)
		}
	}
	if err := store.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(t, "block", "list", "--snapshot", root)
	if code != cli.ExitOK || !strings.Contains(out, "0200-5e10-0001") || !strings.Contains(out, "0200-5e10-0002") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, diag)
	}
}

func TestSelectedSnapshotSkipsUnrelatedCorruptDevice(t *testing.T) {
	t.Parallel()
	root := snapshotRoot(t)
	bad := filepath.Join(root, "198.51.100.2")
	if err := os.Mkdir(bad, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "broken.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"--snapshot", "--collection-dir"} {
		code, out, diag := run(t, "locate", "alice", "--select", "198.51.100.1", source, root)
		if code != cli.ExitOK || !strings.Contains(out, "alice") {
			t.Fatalf("%s: exit %d, %s", source, code, diag)
		}
	}
}
