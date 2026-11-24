//go:build scripted

package cli_test

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/expect/record"
	"github.com/gatework/net-connector/connectortest"

	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

// These tests drive the real command line through net-connector against a
// scripted H3C controller: dial, login, paging, collection, parsing, the
// cache and the actions all run as in production. They prove the session
// logic and the command dialogue only; they are no evidence that a real
// controller answers like the script.
//
// They run in the "make scripted" stage (build tag scripted) against the
// workspace checkouts: every script ends with the logout "quit", which
// net-connector v0.10.3 never sends (its Session.Close drops the stream);
// the logout came with CloseContext after that release.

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

func newLab(t *testing.T, cacheYAML ...string) *lab {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".gatework")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "controllers:\n  - {host: 198.51.100.1, name: AC-1}\ncache:\n  timeout: 10s\n" + strings.Join(cacheYAML, "")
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
	code := cli.Run(l.t.Context(), args, cli.Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Home: l.home, Now: time.Now,
		Configure: func(o *bootstrap.Options) {
			o.Transport, o.Recorder = dialer, record.Disabled()
			o.Logger = slog.New(slog.NewTextHandler(testLog{l.t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
		},
	})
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

func TestLive_autoRefreshThenCache(t *testing.T) {
	l := newLab(t)
	// An empty cache is stale: the query refreshes what find needs.
	code, out, errOut := l.run([][]step{clientsDialogue(t)}, "find", "192.0.2.10")
	if code != cli.ExitOK || !strings.Contains(out, "alice") || !strings.Contains(errOut, "刷新 AC-1") {
		t.Fatalf("auto refresh: exit %d\n%s\n%s", code, out, errOut)
	}
	// Within the TTL the cache answers: a dial now would fail the test.
	code, out, errOut = l.run(nil, "find", "192.0.2.10")
	if code != cli.ExitOK || !strings.Contains(out, "alice") || strings.Contains(errOut, "刷新 AC-1") {
		t.Fatalf("cached: exit %d\n%s\n%s", code, out, errOut)
	}
	if code, out, _ := l.run(nil, "status"); code != cli.ExitOK || !strings.Contains(out, "已配置") || !strings.Contains(out, "AC-1") {
		t.Errorf("status: %d\n%s", code, out)
	}
}

func TestLive_failedRefreshFallsBack(t *testing.T) {
	// Client data expires at once, so every query wants a refresh.
	l := newLab(t, "  ttl: {clients: 1ms, dot1x_sessions: 1ms, mac_sessions: 1ms}\n")
	if code, _, _ := l.run([][]step{clientsDialogue(t)}, "find", "alice"); code != cli.ExitOK {
		t.Fatal("seed")
	}
	// The controller drops the session during collection: the query still
	// answers from the cache and says the refresh failed.
	broken := append(login(), connectortest.Hangup(h3c.CommandClients+"\n"))
	code, out, errOut := l.run([][]step{broken}, "find", "alice")
	if code != cli.ExitOK || !strings.Contains(out, "alice") || !strings.Contains(errOut, "刷新失败") {
		t.Fatalf("fallback: exit %d\n%s\n%s", code, out, errOut)
	}
	// Back-off: the next query leaves the failing controller alone.
	code, out, errOut = l.run(nil, "find", "alice")
	if code != cli.ExitOK || !strings.Contains(out, "alice") || !strings.Contains(errOut, "刷新失败") || strings.Contains(errOut, "刷新 AC-1") {
		t.Errorf("back-off: exit %d\n%s", code, errOut)
	}
	// --live is an explicit override and dials despite the back-off; a
	// failed live refresh must not claim the data is live.
	code, _, errOut = l.run([][]step{broken}, "find", "alice", "--live")
	if code != cli.ExitOK || strings.Contains(errOut, "已实时刷新") || !strings.Contains(errOut, "刷新失败") {
		t.Errorf("live override: exit %d\n%s", code, errOut)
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

func TestLive_kick(t *testing.T) {
	l := newLab(t)
	readback := "display wlan client mac-address 0200-5e10-0001 verbose"
	apply := session(
		one(t, readback),
		plain("reset wlan client mac-address 0200-5e10-0001"),
		plain(readback),
	)
	code, out, errOut := l.run([][]step{clientsDialogue(t), apply}, "kick", "192.0.2.10", "--yes")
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
	code, out, errOut := l.run([][]step{clientsDialogue(t), apply}, "block", "add", "alice", "--yes", "--save")
	if code != cli.ExitOK || !strings.Contains(out, "已生效并回读确认") || !strings.Contains(out, "已保存") {
		t.Fatalf("block: exit %d\n%s\n%s", code, out, errOut)
	}
	list := session(plain(h3c.CommandStaticBlacklist, "Total entries: 1", listed))
	code, out, errOut = l.run([][]step{list}, "block", "list")
	if code != cli.ExitOK || !strings.Contains(out, mac) || !strings.Contains(out, "全网一致") {
		t.Fatalf("list: exit %d\n%s\n%s", code, out, errOut)
	}
}

func TestLive_blockAlreadyListedIsSatisfied(t *testing.T) {
	l := newLab(t)
	mac := "0200-5e10-0002"
	apply := session(plain(h3c.CommandStaticBlacklist, "Total entries: 1", mac+"   permanent"))
	code, out, errOut := l.run([][]step{clientsDialogue(t), apply}, "block", "add", mac, "--yes")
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
	code, out, _ := l.run(nil, "status", "--offline")
	if code != cli.ExitOK || !strings.Contains(out, "漫游轨迹") || strings.Contains(out, "漫游轨迹  无") {
		t.Errorf("journal not written: %d\n%s", code, out)
	}
}
