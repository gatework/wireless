//go:build scripted

package cli_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/expect/record"
	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/netops/cache"

	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

// The scripted controller exercises the CLI through configuration, transport,
// persistence and readback. Each session must finish its exact dialogue.

type step = connectortest.Step

const prompt = "<AC-1>"

// login is what the connector does after the stream opens.
func login() []step {
	return []step{
		connectortest.Send("\r\n" + prompt),
		connectortest.Reply("screen-length disable\n", "screen-length disable\r\n"+prompt),
	}
}

func bye() step { return connectortest.Hangup("quit\n") }

// answer replies to command with a fixture, as the controller prints it.
func answer(t *testing.T, command, fixture string) step {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "vendors", "h3c", "testdata", fixture))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(strings.TrimSuffix(string(body), "\n"), "\n", "\r\n")
	return connectortest.Reply(command+"\n", text)
}

// plain replies to command with lines, framed by echo and prompt.
func plain(command string, lines ...string) step {
	return connectortest.Reply(command+"\n", command+"\r\n"+strings.Join(append(lines, prompt), "\r\n"))
}

// testLog writes connector debug lines to the test log.
type testLog struct{ t *testing.T }

func (w testLog) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

// session joins one dial's steps: login, commands, logout.
func session(steps ...step) []step { return append(append(login(), steps...), bye()) }

// lab is a home with one configured controller and credentials.
type lab struct {
	t    *testing.T
	home string
}

func newLab(t *testing.T) *lab {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".gatework")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "controllers:\n  - {host: 198.51.100.1, name: AC-1}\ncache:\n  timeout: 10s\n"
	if err := os.WriteFile(filepath.Join(dir, "wireless.yml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("NC_DEVICE_USERNAME=ops\nNC_DEVICE_PASSWORD=pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &lab{t: t, home: home}
}

// run executes the CLI with one scripted dial per script; an unexpected
// dial or byte fails the test.
func (l *lab) run(scripts [][]step, args ...string) (int, string, string) {
	l.t.Helper()
	var out, errOut bytes.Buffer
	dialer := connectortest.NewDialer(l.t, scripts...)
	args = append(args, "--settings", filepath.Join(l.home, ".gatework", "wireless.yml"), "--collection-dir", filepath.Join(l.home, "collection"))
	code := cli.Run(l.t.Context(), args, cli.Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Home: l.home, Now: time.Now,
		Configure: func(o *bootstrap.Options) {
			o.Transport, o.Recorder = dialer, record.Disabled()
			o.Logger = slog.New(slog.NewTextHandler(testLog{l.t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
		},
	})
	if len(dialer.Auth) != len(scripts) {
		l.t.Errorf("expected %d controller sessions, used %d", len(scripts), len(dialer.Auth))
	}
	return code, out.String(), errOut.String()
}

// clientsDialogue answers a refresh of clients and both session lists.
func clientsDialogue(t *testing.T) []step {
	t.Helper()
	return session(
		answer(t, h3c.CommandClients, "clients.txt"),
		answer(t, h3c.CommandDot1X, "dot1x.txt"),
		answer(t, h3c.CommandMAC, "mac.txt"),
	)
}

func locateDialogue(t *testing.T) []step {
	t.Helper()
	return session(
		answer(t, h3c.CommandAccessPoints, "aps.txt"),
		answer(t, h3c.CommandBlocked, "blocked.txt"),
		answer(t, h3c.CommandClients, "clients.txt"),
		answer(t, h3c.CommandDot1X, "dot1x.txt"),
		answer(t, h3c.CommandConflicts, "conflicts.txt"),
		answer(t, h3c.CommandMAC, "mac.txt"),
	)
}

func TestLive_collectThenQuery(t *testing.T) {
	l := newLab(t)
	code, out, diag := l.run([][]step{locateDialogue(t)}, "locate", "192.0.2.10", "--collect")
	if code != cli.ExitOK || !strings.Contains(out, "alice") || !strings.Contains(diag, "采集回执") {
		t.Fatalf("collection: exit %d\n%s\n%s", code, out, diag)
	}
	code, out, diag = l.run(nil, "locate", "192.0.2.10")
	if code != cli.ExitOK || !strings.Contains(out, "alice") || !strings.Contains(diag, "已保存快照") {
		t.Fatalf("saved query: exit %d\n%s\n%s", code, out, diag)
	}
	code, out, diag = l.run(nil, "locate", "alice", "--collect", "--max-age", "5m")
	if code != cli.ExitOK || !strings.Contains(out, "alice") || !strings.Contains(diag, "复用 1 台") {
		t.Fatalf("verified reuse: exit %d\n%s\n%s", code, out, diag)
	}
	if code, out, _ := l.run(nil, "collection", "status"); code != cli.ExitOK || !strings.Contains(out, "跳过凭据检查") || !strings.Contains(out, "AC-1") {
		t.Errorf("status: %d\n%s", code, out)
	}
}

func TestLive_failedCollectionKeepsSavedObservations(t *testing.T) {
	l := newLab(t)
	if code, _, diag := l.run([][]step{locateDialogue(t)}, "locate", "alice", "--collect"); code != cli.ExitOK {
		t.Fatalf("seed: %d %s", code, diag)
	}
	broken := append(login(), connectortest.Hangup(h3c.CommandAccessPoints+"\n"))
	code, out, diag := l.run([][]step{broken}, "locate", "alice", "--collect", "--json")
	var query struct {
		Freshness struct {
			Controllers []struct {
				Receipt               cache.Receipt
				LastCollectionFailure string `json:"last_collection_failure"`
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &query); err != nil || code != cli.ExitIncomplete || len(query.Freshness.Controllers) != 1 {
		t.Fatalf("failed collection: %v exit %d\n%s\n%s", err, code, out, diag)
	}
	r := query.Freshness.Controllers[0].Receipt
	if r.Failure == "" || r.Source == cache.SourceReused || r.Source == cache.SourceStored || strings.Contains(out, "alice") {
		t.Fatalf("failed collection used prior evidence: %+v %s", r, out)
	}
	code, out, diag = l.run(nil, "locate", "alice")
	if code != cli.ExitOK || !strings.Contains(out, "alice") || !strings.Contains(diag, "已保存快照") {
		t.Fatalf("saved evidence after failure: exit %d\n%s\n%s", code, out, diag)
	}
	code, out, diag = l.run(nil, "locate", "alice", "--json")
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &query) != nil || len(query.Freshness.Controllers) != 1 || query.Freshness.Controllers[0].LastCollectionFailure != string(r.Failure) {
		t.Fatalf("saved evidence lost the last collection failure: %d %s %s", code, out, diag)
	}
}

// one is the verbose record of the client the actions target.
func one(t *testing.T, command string) step {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "vendors", "h3c", "testdata", "clients.txt"))
	if err != nil {
		t.Fatal(err)
	}
	record, _, _ := strings.Cut(string(body), "--------------------------------------------------------------------------------")
	record = strings.SplitN(record, "\n", 2)[1] // drop the original echo
	lines := strings.Split(strings.TrimRight(record, "\n"), "\n")
	return plain(command, lines...)
}

func TestLive_disconnect(t *testing.T) {
	l := newLab(t)
	readback := "display wlan client mac-address 0200-5e10-0001 verbose"
	apply := session(
		one(t, readback),
		plain("reset wlan client mac-address 0200-5e10-0001"),
		plain(readback),
	)
	code, out, errOut := l.run([][]step{clientsDialogue(t)}, "client", "disconnect", "plan", "192.0.2.10", "--collect")
	if code != cli.ExitOK || !strings.Contains(out, "reset wlan client mac-address 0200-5e10-0001") {
		t.Fatalf("plan: exit %d\n%s\n%s", code, out, errOut)
	}
	code, out, errOut = l.run([][]step{clientsDialogue(t), apply}, "client", "disconnect", "apply", "192.0.2.10", "--yes")
	if code != cli.ExitOK || !strings.Contains(out, "已生效并回读确认") || !strings.Contains(out, "执行日志") {
		t.Fatalf("kick: exit %d\n%s\n%s", code, out, errOut)
	}
}

// config answers a configuration-mode command at the system-view prompt.
func config(command string) step {
	return connectortest.Reply(command+"\n", command+"\r\n[AC-1]")
}

func TestLive_blockSavesAndLists(t *testing.T) {
	l := newLab(t)
	mac := "0200-5e10-0001"
	listed := mac + "   permanent"
	apply := session(
		plain(h3c.CommandStaticBlacklist, "Total entries: 0"),
		connectortest.Reply("system-view\n", "system-view\r\nSystem View: return to User View with Ctrl+Z.\r\n[AC-1]"),
		config("wlan static-blacklist mac-address "+mac),
		connectortest.Reply("return\n", "return\r\n"+prompt),
		plain("reset wlan client mac-address "+mac),
		plain(h3c.CommandStaticBlacklist, "Total entries: 1", listed),
		plain("save force", "Validating file. Please wait....", "Saved the current configuration to mainboard device successfully."),
	)
	code, out, errOut := l.run([][]step{clientsDialogue(t), apply}, "block", "add", "apply", "alice", "--yes", "--save", "--json")
	var doc struct {
		Result []struct {
			MAC, Plan, Status string
			Saved             bool
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != cli.ExitOK || len(doc.Result) != 1 {
		t.Fatalf("block: %v exit %d\n%s\n%s", err, code, out, errOut)
	}
	row := doc.Result[0]
	if row.MAC != "02:00:5e:10:00:01" || row.Plan == "" || row.Plan == row.MAC || row.Status != "verified" || !row.Saved {
		t.Fatalf("block receipt: %+v", row)
	}
	list := session(plain(h3c.CommandConfiguration, "#", " sysname AC-1", "#", "wlan static-blacklist mac-address "+mac, "#", "return"))
	code, out, errOut = l.run([][]step{list}, "block", "list", "--collect")
	if code != cli.ExitOK || !strings.Contains(out, mac) || !strings.Contains(out, "全网一致") {
		t.Fatalf("list: exit %d\n%s\n%s", code, out, errOut)
	}
}

func TestLive_blockAlreadyListedIsSatisfied(t *testing.T) {
	l := newLab(t)
	mac := "0200-5e10-0002"
	apply := session(plain(h3c.CommandStaticBlacklist, "Total entries: 1", mac+"   permanent"))
	code, out, errOut := l.run([][]step{clientsDialogue(t), apply}, "block", "add", "apply", mac, "--yes")
	if code != cli.ExitOK || !strings.Contains(out, "本就如此") {
		t.Fatalf("satisfied: exit %d\n%s\n%s", code, out, errOut)
	}
}

func TestLive_watchFeedsTheJournal(t *testing.T) {
	l := newLab(t)
	round := session(answer(t, h3c.CommandClients, "clients.txt"))
	code, _, errOut := l.run([][]step{round}, "watch", "--rounds", "1")
	if code != cli.ExitOK || !strings.Contains(errOut, "第 1 轮") {
		t.Fatalf("watch: exit %d\n%s", code, errOut)
	}
	code, out, _ := l.run(nil, "collection", "status")
	if code != cli.ExitOK || !strings.Contains(out, "漫游轨迹") || strings.Contains(out, "漫游轨迹  无") {
		t.Errorf("journal not written: %d\n%s", code, out)
	}
}
