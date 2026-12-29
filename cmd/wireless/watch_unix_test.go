//go:build scripted && unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/term"
)

// A child process exercises the real signal handlers with no controller
// settings, credentials or external jobs. Signal only after the first job.
func TestWatchSIGTERM(t *testing.T) {
	if os.Getenv("WIRELESS_TEST_WATCH_CHILD") == "1" {
		os.Args = []string{"wireless", "watch", "--all", "--no-settings", "--json", "--rounds", "2"}
		main()
		return
	}
	t.Parallel()
	home := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestWatchSIGTERM$")
	cmd.Dir = home
	root := filepath.Join(home, ".gatework")
	// --no-settings skips the module settings only. Give watch a managed
	// environment with no devices so the child cannot dial a controller.
	config := filepath.Join(root, "environments", "default", "config")
	if err := os.MkdirAll(config, 0700); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		filepath.Join(root, "gatework.yml"):      "layout_version: 4\n",
		filepath.Join(config, "environment.yml"): "inventory: inventory.yml\n",
		filepath.Join(config, "inventory.yml"):   "devices: []\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd.Env = []string{"WIRELESS_TEST_WATCH_CHILD=1", "HOME=" + home}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	diag, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := false
	lines := bufio.NewScanner(diag)
	for lines.Scan() {
		if !ready && strings.Contains(lines.Text(), "watch clients") {
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Error(err)
			}
			ready = true
		}
	}
	if err := lines.Err(); err != nil {
		t.Error(err)
	}
	err = cmd.Wait()
	var exit *exec.ExitError
	if !ready || !errors.As(err, &exit) || exit.ExitCode() != term.ExitInterrupted {
		t.Fatalf("ready=%v exit=%v stdout=%s", ready, err, &stdout)
	}
	var doc struct {
		Result struct {
			Status job.Status
			Rounds int
		}
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil || doc.Result.Status != job.StatusCancelled || doc.Result.Rounds != 1 {
		t.Fatalf("incomplete shutdown report: %s (%v)", &stdout, err)
	}
}
