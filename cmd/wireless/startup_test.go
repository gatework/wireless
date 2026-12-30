package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/internal/inspection"
)

// Exercise the real process entry before dispatch. A missing settings file
// must not turn an inspection request into a bare station lookup.
func TestInspectStartupFailure(t *testing.T) {
	if os.Getenv("WIRELESS_TEST_INSPECT_CHILD") == "1" {
		os.Args = append([]string{"wireless"}, os.Args[slices.Index(os.Args, "--")+1:]...)
		main()
		return
	}
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	for _, tc := range []struct {
		args []string
		op   string
	}{
		{[]string{"ap", "list", "--collection-id", "w1", "--json"}, "wireless.ap.list"},
		{[]string{"client", "associations", "--target", "192.0.2.1", "--format", "json"}, "wireless.client.associations"},
		{[]string{"client", "associations", "--target", "--json"}, ""},
	} {
		cmd := exec.CommandContext(t.Context(), exe, append([]string{"-test.run=^TestInspectStartupFailure$", "--", "inspect"}, tc.args...)...)
		cmd.Dir = home
		cmd.Env = []string{"WIRELESS_TEST_INSPECT_CHILD=1", "HOME=" + home, "GATEWORK_HOME=" + filepath.Join(home, "missing")}
		out, err := cmd.Output()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != term.ExitUsage {
			t.Fatalf("inspect %v: unexpected exit %v", tc.args, err)
		}
		if tc.op == "" {
			if len(out) != 0 || len(exit.Stderr) == 0 {
				t.Errorf("--target value was parsed as an output flag: %s", out)
			}
			continue
		}
		var doc struct {
			Operation string
			Issues    []struct{ Code string }
		}
		if err := json.Unmarshal(out, &doc); err != nil || doc.Operation != tc.op || len(doc.Issues) != 1 || doc.Issues[0].Code != "invalid_config" {
			t.Errorf("inspect %v: want %s invalid_config, got %s (%v)", tc.args, tc.op, out, err)
		}
	}
}

func TestInspectProcessCommands(t *testing.T) {
	t.Parallel()
	for _, spec := range inspection.Specs() {
		path := spec.Name
		if strings.Contains(spec.Name, ".") {
			path = "inspect." + path
		}
		args := strings.Split(path, ".")
		args = append(args, "--offset", "1", "--environment", "lab")
		opts := ncli.ProcessOptions(cli.ProcessCommands, args)
		if opts.Command != path || opts.Acquisition || !opts.EnvironmentSet || opts.Environment != "lab" {
			t.Errorf("%s: startup options %+v", path, opts)
		}
	}
	for _, cmd := range cli.OperatorCommands().Commands() {
		if cmd.Name() == "inspect" || cmd.Name() == "coverage" || cmd.Name() == "redundancy" {
			t.Fatal("native reads must not be registered as linked CLI operations")
		}
	}
}
