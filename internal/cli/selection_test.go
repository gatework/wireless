package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/wireless/internal/cli"
)

func TestSnapshotSelectionUsesControllerIdentity(t *testing.T) {
	root := snapshotRoot(t)
	st, err := snapshot.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	subjects := []device.Device{
		{Name: "inventory-one", Mgmt: netip.MustParseAddr("198.51.100.1"), Site: "lab", Role: "wlc", Model: "WX", Labels: map[string]string{"state": "production"}},
		{Name: "inventory-two", Mgmt: netip.MustParseAddr("198.51.100.2"), Site: "lab", Role: "wlc", Model: "WX", Labels: map[string]string{"state": "maintenance"}},
	}
	for _, d := range subjects {
		if err := st.SetStatus(t.Context(), d.Mgmt, cache.Status{Receipt: &cache.Receipt{Device: d}}); err != nil {
			t.Fatal(err)
		}
	}
	bad := filepath.Join(root, subjects[1].Mgmt.String())
	if err := os.Mkdir(bad, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "bad.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--snapshot", "--collection-dir"} {
		for _, scope := range [][]string{
			{"--select", "role=wlc,site=lab,model=WX", "--exclude", "label:state=maintenance"},
			{"--select", "site=lab,label:state=production"},
		} {
			args := append([]string{"locate", "alice", flag, root, "--json"}, scope...)
			code, out, diag := run(t, args...)
			var doc struct {
				Freshness struct {
					Controllers []struct{ Receipt cache.Receipt }
				}
			}
			if err := json.Unmarshal([]byte(out), &doc); err != nil || code != cli.ExitOK || len(doc.Freshness.Controllers) != 1 || doc.Freshness.Controllers[0].Receipt.Device.Name != "inventory-one" || !strings.Contains(out, "alice") {
				t.Fatalf("%s: exit %d, %s, JSON %v", flag, code, diag, err)
			}
		}
	}
	code, out, _ := run(t, "locate", "alice", "--select", "hostname=inventory-one", "--exclude", "hostname=AC-1", "--exclude", "198.51.100.2", "--snapshot", root)
	if code != cli.ExitIncomplete || strings.Contains(out, "alice") {
		t.Fatalf("observed alias exclusion: %d %s", code, out)
	}
}

func TestCollectionSkipsExcludedLocalPeer(t *testing.T) {
	root := snapshotRoot(t)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	called := make(chan struct{}, 1)
	go func() {
		if c, err := listener.Accept(); err == nil {
			called <- struct{}{}
			c.Close()
		}
	}()
	home := t.TempDir()
	path := filepath.Join(home, "wireless.yml")
	body := fmt.Sprintf("controllers:\n  - {host: 198.51.100.1, name: AC-1, site: lab, role: wlc}\n  - {host: 127.0.0.1, name: AC-2, site: lab, role: wlc, labels: {state: maintenance}}\nssh: {port: %d, connect_retries: 0}\n", listener.Addr().(*net.TCPAddr).Port)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	env := cli.Env{Home: home, Stdout: &out, Stderr: &diag, Now: func() time.Time { return time.Date(2026, 11, 13, 7, 48, 0, 0, time.UTC) }, Environ: []string{"NC_DEVICE_USERNAME=fixture", "NC_DEVICE_PASSWORD=fixture"}}
	args := []string{"health", "--collect", "--max-age", "5m", "--settings", path, "--collection-dir", root, "--select", "site=lab,role=wlc", "--exclude", "label:state=maintenance", "--json"}
	code := cli.Run(t.Context(), args, env)
	var doc struct {
		Freshness struct {
			Controllers []struct{ Receipt cache.Receipt }
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != cli.ExitOK || len(doc.Freshness.Controllers) != 1 || doc.Freshness.Controllers[0].Receipt.Source != cache.SourceReused {
		t.Fatalf("exit %d, stderr %q, controllers %+v, JSON %v", code, &diag, doc.Freshness.Controllers, err)
	}
	select {
	case <-called:
		t.Fatal("excluded controller received a connection")
	default:
	}
}
