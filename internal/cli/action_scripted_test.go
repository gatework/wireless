//go:build scripted

package cli_test

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/net-connector/transport"
	"github.com/gatework/netops/v2/apply"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

type revokingStationDialer struct {
	*connectortest.Dialer
	revoke func() error
}

func (d *revokingStationDialer) Dial(ctx context.Context, target transport.Target, auth transport.Auth, window transport.Window) (transport.Connection, error) {
	if len(d.Auth) == 1 {
		if err := d.revoke(); err != nil {
			return transport.Connection{}, err
		}
	}
	return d.Dialer.Dial(ctx, target, auth, window)
}

func TestLive_stationVerificationRechecksAccess(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"inventory", "external grant"} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, true)
			plan := decode[struct {
				ID string `json:"plan_id"`
			}](t,
				l.run(cli.ExitOK, [][]step{authDialogue(t)}, "change", "--plan", "--action", "block", "alice", "--live")).Result
			listed := session(plain(h3c.CommandStaticBlacklist, "Total entries: 1", stationMAC+"   permanent"))
			absent := session(plain(readStation, "Total number of clients: 0"))
			rep := decode[bootstrap.AttemptReport](t,
				l.run(cli.ExitOK, [][]step{listed, absent}, "change", "--apply", plan.ID, "--confirm", plan.ID)).Result
			ctx := t.Context()
			// The first proof is authorized. Access changes while logging in
			// for the second step, so that session must close without a read.
			d := &revokingStationDialer{Dialer: connectortest.NewDialer(t, listed, session())}
			if source == "inventory" {
				d.revoke = func() error {
					path := filepath.Join(l.home, ".gatework", "environments", "controllers.yml")
					return os.WriteFile(path, []byte("devices:\n  - {id: ac2, name: AC-2, mgmt: 198.51.100.2, platform: h3c_wireless}\n"), 0600)
				}
			} else {
				var revoked atomic.Bool
				d.revoke = func() error { revoked.Store(true); return nil }
				ctx = operator.Operation{}.WithDeviceAuthorization(ctx, func(module string, target device.Device) bool {
					return module == "wireless" && target.ID == "ac1" && !revoked.Load()
				})
			}
			var out, diag bytes.Buffer
			code := cli.Run(ctx, []string{"change", "--verify", rep.Execution, "--settings", l.settings, "--json"}, cli.Env{
				Home: l.home, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &diag,
				Configure: func(o *bootstrap.Options) { o.Transport, o.DisableRecording = d, true },
			})
			doc := decode[struct {
				Steps      []bootstrap.StationProof
				Stopped    string
				NotChecked int `json:"not_checked"`
			}](t, out.Bytes())
			if code != term.ExitUndecided || len(d.Auth) != 2 || doc.Result.Stopped != "permission_denied" ||
				doc.Result.NotChecked != 1 || len(doc.Result.Steps) != 1 || !doc.Result.Steps[0].RuntimeVerified ||
				doc.Result.Steps[0].Step != rep.Outcomes[0].Plan {
				t.Fatalf("revoked verification: exit=%d sessions=%d %s %s", code, len(d.Auth), &out, &diag)
			}
		})
	}
}

func newKickPlan(t *testing.T) (*lab, string, []string) {
	t.Helper()
	l := newLab(t, true)
	plan := decode[struct {
		ID string `json:"plan_id"`
	}](t, l.run(cli.ExitOK, [][]step{authDialogue(t)}, "change", "--plan", "--action", "kick", "alice", "--live")).Result
	return l, plan.ID, []string{"change", "--apply", plan.ID, "--confirm", plan.ID}
}

func TestLive_stationAttemptIndex(t *testing.T) {
	t.Parallel()
	kick := plain("reset wlan client mac-address " + stationMAC)
	success := session(oneStation(readStation), kick, plain(readStation, "Total number of clients: 0"))
	for _, tc := range []struct {
		script []step
		exit   int
		state  string
	}{
		{success, cli.ExitOK, "succeeded"},
		{session(plain(readStation, "bad reply")), cli.ExitIncomplete, "failed"},
		{session(oneStation(readStation), kick, oneStation(readStation)), term.ExitUndecided, "unconfirmed"},
	} {
		l, id, args := newKickPlan(t)
		layout := nboot.Env{App: "wireless", Home: l.home}
		path, err := environment.Path(layout.DataRoot(), "lab")
		if err != nil {
			t.Fatal(err)
		}
		rep := decode[bootstrap.AttemptReport](t, l.run(tc.exit, [][]step{tc.script}, args...)).Result
		var state string
		err = environment.Read(t.Context(), path, func(db *sql.DB) error {
			return db.QueryRowContext(t.Context(), "SELECT status FROM v1_attempts WHERE attempt_id=? AND plan_id=?", rep.Execution, id).Scan(&state)
		})
		if err != nil || state != tc.state {
			t.Fatal("attempt index", state, tc.state, err)
		}
		if tc.state == "succeeded" {
			// A fresh association with the same MAC must never be kicked by
			// replaying the old authorization.
			repeat := decode[bootstrap.AttemptReport](t, l.run(cli.ExitIncomplete, [][]step{session(oneStation(readStation))}, args...)).Result
			if repeat.Previous != rep.Execution || len(repeat.Outcomes) != 1 || repeat.Outcomes[0].Record.Mode != apply.ModeDryRun ||
				repeat.Outcomes[0].Record.Sent() || repeat.Outcomes[0].Succeeded() {
				t.Fatalf("replay wrote or reported success for changed state: %+v", repeat)
			}
			l.run(cli.ExitOK, nil, "change", "--show", repeat.Execution)
		} else {
			repeat := decode[bootstrap.AttemptReport](t, l.run(tc.exit, nil, args...)).Result
			if repeat.Previous != rep.Execution || repeat.Finished || len(repeat.Outcomes) != 0 {
				t.Fatalf("retry started after failure: %+v", repeat)
			}
		}
	}
	l, _, args := newKickPlan(t)
	// Losing stdout after a write cannot turn it into a retryable failure.
	d := connectortest.NewDialer(t, success)
	r, w := io.Pipe()
	_ = r.Close()
	defer w.Close()
	var diag bytes.Buffer
	code := cli.Run(t.Context(), append(args, "--settings", l.settings, "--json"), cli.Env{
		Home: l.home, Stdin: strings.NewReader(""), Stdout: w, Stderr: &diag,
		Configure: func(o *bootstrap.Options) { o.Transport, o.DisableRecording = d, true },
	})
	if code != term.ExitUndecided || len(d.Auth) != 1 || !strings.Contains(diag.String(), "执行 ID") {
		t.Fatal("lost receipt", code, diag.String())
	}
}

// An older plan or a copied plan without the write authorization remains
// reviewable. Historical verification is read-only and may not re-arm it.
func TestLive_stationMissingClaim(t *testing.T) {
	t.Parallel()
	l, id, args := newKickPlan(t)
	absent := plain(readStation, "Total number of clients: 0")
	rep := decode[bootstrap.AttemptReport](t, l.run(cli.ExitOK, [][]step{session(absent)}, args...)).Result
	layout := nboot.Env{App: "wireless", Home: l.home}
	if err := os.Remove(filepath.Join(layout.ToolDir("lab"), "actions", "plans", "claims", id+".json")); err != nil {
		t.Fatal(err)
	}
	l.run(cli.ExitOK, nil, "change", "--show", id)
	l.run(cli.ExitOK, nil, "change", "--show", rep.Execution)
	l.run(cli.ExitOK, [][]step{session(absent)}, "change", "--verify", rep.Execution)
	l.run(cli.ExitIncomplete, nil, args...)
}

func TestLive_stationPreflightOutputFailure(t *testing.T) {
	t.Parallel()
	l, id, args := newKickPlan(t)
	dialer := connectortest.NewDialer(t)
	r, w := io.Pipe()
	_ = r.Close()
	defer w.Close()
	var out bytes.Buffer
	code := cli.Run(t.Context(), append(args, "--settings", l.settings, "--json"), cli.Env{
		Home: l.home, Stdin: strings.NewReader(""), Stdout: &out, Stderr: w,
		Configure: func(o *bootstrap.Options) { o.Transport, o.DisableRecording = dialer, true },
	})
	rep := decode[bootstrap.AttemptReport](t, out.Bytes()).Result
	if code != cli.ExitIncomplete || len(dialer.Auth) != 0 || rep.Plan != id || rep.Execution == "" || !rep.Finished ||
		rep.Preflight == nil || rep.Preflight.Sent || rep.Preflight.Stage != "output" {
		t.Fatalf("preflight exit=%d auth=%d report=%+v", code, len(dialer.Auth), rep)
	}
	shown := decode[bootstrap.AttemptReport](t, l.run(cli.ExitOK, nil, "change", "--show", rep.Execution)).Result
	if shown.Preflight == nil || *shown.Preflight != *rep.Preflight || len(shown.Outcomes) != 0 {
		t.Fatalf("missing durable local outcome: %+v", shown)
	}
	l.run(cli.ExitIncomplete, nil, "change", "--verify", rep.Execution)
	// A local failure occurred before claiming this plan. The next attempt
	// must still perform its own online read.
	l.run(cli.ExitOK, [][]step{session(plain(readStation, "Total number of clients: 0"))}, args...)
}
