package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"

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
		var doc map[string]any
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc["operation"] != "wireless.collect.preview" || doc["result_version"] != float64(3) {
			t.Fatalf("wrong preview operation: %s", &out)
		}
		preview, err := collection.DecodePreview(doc)
		if (err == nil) != (address == "192.0.2.1") || len(preview.Targets) != len(targets) {
			t.Fatalf("admission for %s: %+v, %v", address, preview, err)
		}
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

func TestExplicitScopeAndOrderedCapabilities(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	for _, args := range [][]string{
		{"collect"}, {"collect", "--exclude", "site=hq"},
		{"collect", "--all", "--select", "id=ac1"},
		{"collect", "--dry-run", "--dimension", "unknown"},
		{"cache", "refresh", "--select", "site=hq", "--all"},
		{"cache", "refresh", "--exclude", "site=branch"},
		{"health", "--collect"}, {"watch", "--rounds", "1"},
	} {
		code, body, _ := labRun(t, home, append(args, "--json")...)
		if code != cli.ExitError || !hasFailure(body, "invalid_arguments") {
			t.Fatalf("%v: %d %s", args, code, body)
		}
	}
	code, body, diag := labRun(t, home, "collect", "--dry-run", "--json", "--select", "id=ac1", "--select", "id=ac2", "--exclude", "site=branch",
		"--parallel", "5", "--dimension", "bss", "--dimension", "clients", "--dimension", "bss", "--max-age", "1m")
	var doc struct {
		Result struct {
			Targets []device.Device
			Plan    struct {
				Dims     []string `json:"requested_dimensions"`
				Parallel int
				Age      string `json:"max_age"`
			}
		}
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil || code != cli.ExitOK || diag != "" {
		t.Fatalf("%d %s %s %v", code, body, diag, err)
	}
	result := doc.Result
	if len(result.Targets) != 1 || result.Targets[0].ID != "ac1" || !slices.Equal(result.Plan.Dims, []string{"clients", "bss"}) || result.Plan.Parallel != 1 || result.Plan.Age != "1m0s" {
		t.Fatal(body)
	}
}

func TestGuardRunsBeforeDialer(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	for _, op := range [][]string{{"collect"}, {"cache", "refresh"}, {"summary", "--live"}, {"block", "list", "--live"}} {
		var out, diag bytes.Buffer
		checked := false
		ctx := collection.WithTargetGuard(t.Context(), func(ds []device.Device) error {
			checked = len(ds) == 1 && ds[0].ID == "ac2"
			return errors.New("frozen scope mismatch")
		})
		args := append(slices.Clone(op), "--environment", "lab", "--select", "site=branch", "--json")
		code := cli.Run(ctx, args, cli.Env{Home: home, Stdout: &out, Stderr: &diag})
		if !checked || code == cli.ExitOK {
			t.Fatalf("%v guard=%t status=%d %s %s", op, checked, code, &out, &diag)
		}
	}
}

func TestLinkedCollectionParallelBudget(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	settings := filepath.Join(home, "wireless.yml")
	body := "controllers:\n  - {id: ac-1, host: 192.0.2.1, name: AC-1}\n  - {id: ac-2, host: 192.0.2.2, name: AC-2}\n"
	for _, tc := range []struct {
		config      string
		limit, want int
	}{
		{"parallel: 1\n", 2, 1},
		{"parallel: 1\n", 0, 2},
		{"", 1, 1},
	} {
		if err := os.WriteFile(settings, []byte(tc.config+body), 0600); err != nil {
			t.Fatal(err)
		}
		ctx := operator.WithParallelLimit(t.Context(), tc.limit)
		var out, diag bytes.Buffer
		args := []string{"collect", "--settings", settings, "--parallel", "4", "--dry-run", "--json"}
		code := cli.Run(ctx, args, cli.Env{Stdout: &out, Stderr: &diag, Home: home})
		var result struct {
			Result struct{ Plan struct{ Parallel int } }
		}
		if err := json.Unmarshal(out.Bytes(), &result); err != nil || code != cli.ExitOK || result.Result.Plan.Parallel != tc.want {
			t.Errorf("%+v: got %d %s %s (%v)", tc, code, &out, &diag, err)
		}
	}
}
