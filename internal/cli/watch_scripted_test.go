//go:build scripted

package cli_test

import (
	"bytes"
	"os"
	"strings"
	"testing"

	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestLive_watchPartialAndRecovery(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	const settings = "parallel: 1\ncontrollers:\n  - {host: 198.51.100.1, id: ac1}\n  - {host: 198.51.100.2, id: ac2}\n"
	if err := os.WriteFile(l.settings, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	ok := session(answer(t, h3c.CommandClients, "clients.txt"))
	bad := session(plain(h3c.CommandClients, "Total number of clients: 3"))
	type result struct {
		Status         job.Status
		Rounds, Failed int
	}
	got := decode[result](t, l.run(cli.ExitIncomplete, [][]step{ok, bad}, "watch", "--all", "--rounds", "1")).Result
	if got.Status != job.StatusFailed || got.Rounds != 1 || got.Failed != 1 {
		t.Fatalf("partial batch: %+v", got)
	}
	status := decode[struct {
		Runs []job.Run `json:"last_runs"`
	}](t, l.run(cli.ExitOK, nil, "status")).Result
	if len(status.Runs) != 1 || status.Runs[0].Status != job.StatusFailed || len(status.Runs[0].Codes) == 0 || status.Runs[0].Summary != "1/2 controllers complete" {
		t.Fatalf("partial job: %+v", status)
	}
	got = decode[result](t, l.run(cli.ExitOK, [][]step{ok, ok}, "watch", "--all", "--rounds", "1")).Result
	if got.Status != job.StatusSucceeded || got.Rounds != 1 || got.Failed != 0 {
		t.Fatalf("recovered batch: %+v", got)
	}
}

func TestLive_noAuthorizedControllers(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	l.run(cli.ExitOK, [][]step{session(answer(t, h3c.CommandClients, "clients.txt"))}, "watch", "--all", "--rounds", "1")
	ctx := (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return false })
	for _, command := range []string{"status", "find", "trend"} {
		args := []string{command, "--settings", l.settings, "--offline", "--json"}
		if command == "find" {
			args = append(args, stationMAC)
		}
		var stdout, stderr bytes.Buffer
		code := cli.Run(ctx, args, cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr, Home: l.home})
		if code != cli.ExitOK && code != cli.ExitIncomplete {
			t.Fatalf("%s exit %d: %s", command, code, stderr.String())
		}
		for _, s := range []string{"198.51.100.1", "AC-1", "alice", "AP-1F-01"} {
			if strings.Contains(stdout.String()+stderr.String(), s) {
				t.Fatalf("%s showed out-of-scope device %q", command, s)
			}
		}
	}
}

func TestLive_watchPublicationFailure(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	layout := nbootstrap.Env{App: "wireless", Home: l.home}
	path, err := environment.Path(layout.DataRoot(), layout.EnvironmentName(nil))
	if err != nil {
		t.Fatal(err)
	}
	// A directory in place of the database makes this failure independent
	// of platform-specific file permission checks and current user privileges.
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	ok := session(answer(t, h3c.CommandClients, "clients.txt"))
	got := decode[struct {
		Status job.Status
		Failed int
	}](t, l.run(cli.ExitIncomplete, [][]step{ok}, "watch", "--all", "--rounds", "1")).Result
	if got.Status != job.StatusFailed || got.Failed != 1 {
		t.Fatalf("missing failure: %+v", got)
	}
	cfg, err := bootstrap.Load(t.Context(), bootstrap.Options{Home: l.home, ConfigPath: l.settings, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if days, err := cfg.Sightings().Days(); err != nil || len(days) != 0 {
		t.Fatalf("failed publication produced sightings %v, %v", days, err)
	}
	runs, err := cfg.RecentRuns(t.Context(), "clients")
	if err != nil || len(runs) != 1 || len(runs[0].Codes) == 0 || runs[0].Codes[0] != failure.CodeStorage || runs[0].Summary != "1/1 controllers complete" {
		t.Fatalf("missing storage failure: %+v %v", runs, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	l.run(cli.ExitOK, [][]step{ok}, "watch", "--all", "--rounds", "1")
}
