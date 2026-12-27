package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/device"

	"github.com/gatework/wireless/internal/cli"
)

func TestCollectPreviewUsesOnlyConfiguredControllers(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	settings := filepath.Join(home, "controllers.yml")
	body := "controllers:\n  - {id: ac-1, host: 192.0.2.1, name: AC-1}\n  - {id: ac-2, host: 192.0.2.2, name: AC-2}\n"
	if err := os.WriteFile(settings, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(home, "exports")
	for _, address := range []string{"192.0.2.1", "192.0.2.222"} {
		var out, diag bytes.Buffer
		args := []string{"collect", "--settings", settings, "--select", address, "--env-file", filepath.Join(home, "missing.env"), "--dry-run", "--quiet", "--json", "--output", root}
		if code := cli.Run(t.Context(), args, cli.Env{Stdout: &out, Stderr: &diag, Home: home}); code != cli.ExitOK || diag.Len() != 0 {
			t.Fatalf("preview: exit %d, stderr %q", code, diag.String())
		}
		var result struct {
			Result struct{ Targets []device.Device }
		}
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		targets := result.Result.Targets
		if address == "192.0.2.222" {
			if targets == nil || len(targets) != 0 {
				t.Fatalf("unconfigured address yielded %v", targets)
			}
		} else if len(targets) != 1 || targets[0].Mgmt.String() != address || targets[0].ID != "ac-1" {
			t.Fatalf("configured selection yielded %v", targets)
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 1 {
		t.Fatalf("preview changed home: %v, %v", entries, err)
	}
}

func TestCollectPreviewMarksUnresolvedDiscovery(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	settings := filepath.Join(home, "wireless.yml")
	writeErr := os.WriteFile(settings, []byte("netdisco: {url: https://fixture.invalid}\n"), 0600)
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	var out, diag bytes.Buffer
	args := []string{"collect", "--settings", settings, "--env-file", filepath.Join(home, "missing.env"), "--dry-run", "--json"}
	code := cli.Run(t.Context(), args, cli.Env{Stdout: &out, Stderr: &diag, Home: home})
	var doc struct {
		Status string
		Result struct {
			Targets        []device.Device
			DynamicPending bool `json:"dynamic_pending"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != cli.ExitIncomplete || doc.Status != "partial" || !doc.Result.DynamicPending || doc.Result.Targets == nil || len(doc.Result.Targets) != 0 {
		t.Fatalf("incomplete preview: %d %s %s (%v)", code, &out, &diag, err)
	}
}
