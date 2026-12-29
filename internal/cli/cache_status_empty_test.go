package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/cli/cachecmd"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"

	"github.com/gatework/wireless/internal/cli"
)

func TestCacheStatusEmptyInventory(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	root := filepath.Join(home, "project")
	dir := filepath.Join(root, "environments", "prd", "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "inventory.yml")
	write(filepath.Join(root, "gatework.yml"), "layout_version: 4\ndefault_environment: prd\n")
	write(filepath.Join(dir, "environment.yml"), "inventory: inventory.yml\n")
	write(file, "devices: []\n")
	run := func(ctx context.Context, args ...string) (int, string) {
		t.Helper()
		var out, diag bytes.Buffer
		code := cli.Run(ctx, args, cli.Env{
			Home: home, Environ: []string{"GATEWORK_HOME=" + root, "GATEWORK_ENVIRONMENT=prd"},
			Stdin: strings.NewReader(""), Stdout: &out, Stderr: &diag,
		})
		return code, out.String()
	}
	ctx := t.Context()
	code, text := run(ctx, "cache", "status", "--json")
	var doc struct{ Result cachecmd.StatusResult }
	if code != cli.ExitOK || json.Unmarshal([]byte(text), &doc) != nil || doc.Result.Environment != "prd" ||
		doc.Result.Devices == nil || len(doc.Result.Devices) != 0 {
		t.Fatalf("empty cache status: exit %d, body %s", code, text)
	}
	if code, text = run(ctx, "cache", "status"); code != cli.ExitOK || !strings.Contains(text, "设备 0 台") {
		t.Fatalf("text status: exit %d, body %s", code, text)
	}
	for _, args := range [][]string{
		{"cache", "status", "--select", "id=absent"},
		{"cache", "status", "--exclude", "id=absent"},
		{"cache", "refresh", "--all"},
		{"cache", "import", t.TempDir()},
		{"collect", "--all"},
	} {
		code, text = run(ctx, append(args, "--json")...)
		if code != cli.ExitIncomplete || !hasFailure(text, "inventory_incomplete") {
			t.Errorf("empty inventory %v: exit %d, body %s", args, code, text)
		}
	}
	scoped := operator.Operation{}.WithDeviceAuthorization(ctx, func(string, device.Device) bool { return false })
	if code, text = run(scoped, "cache", "status", "--json"); code != cli.ExitIncomplete || !hasFailure(text, "inventory_incomplete") {
		t.Fatalf("restricted status: exit %d, body %s", code, text)
	}
	write(file, "devices: [{id: leaf, platform: cisco_nxos, mgmt: 127.0.0.1}]\n")
	if code, text = run(ctx, "cache", "status", "--json"); code != cli.ExitIncomplete || !hasFailure(text, "inventory_incomplete") {
		t.Fatalf("non-wireless targets: exit %d, body %s", code, text)
	}
	write(file, "devices: [\n")
	if code, _ = run(ctx, "cache", "status", "--json"); code == cli.ExitOK {
		t.Fatal("accepted a malformed inventory")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if code, _ = run(ctx, "cache", "status", "--json"); code == cli.ExitOK {
		t.Fatal("accepted a missing inventory")
	}
}
