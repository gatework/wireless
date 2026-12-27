//go:build scripted

package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

type step = connectortest.Step

const (
	prompt      = "<AC-1>"
	stationMAC  = "0200-5e10-0001"
	readStation = "display wlan client mac-address " + stationMAC + " verbose"
)

func login() []step {
	return []step{
		connectortest.Send("\r\n" + prompt),
		connectortest.Reply("screen-length disable\n", "screen-length disable\r\n"+prompt),
	}
}

func session(commands ...step) []step {
	return append(append(login(), commands...), connectortest.Hangup("quit\n"))
}

// plain includes the echo and closing prompt, also for empty tables.
func plain(command string, lines ...string) step {
	return connectortest.Reply(command+"\n", command+"\r\n"+strings.Join(append(lines, prompt), "\r\n"))
}

func answer(t *testing.T, command, fixture string) step {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "vendors", "h3c", "testdata", fixture))
	if err != nil {
		t.Fatal(err)
	}
	// A scoped read can have the same body with a different command echo.
	_, body, ok := strings.Cut(string(b), "\n")
	if !ok {
		t.Fatalf("fixture %s has no command echo", fixture)
	}
	return connectortest.Reply(command+"\n", command+"\r\n"+strings.ReplaceAll(strings.TrimSuffix(body, "\n"), "\n", "\r\n"))
}

func oneStation(command string) step {
	return plain(command, "Total number of clients: 1",
		" MAC address : "+stationMAC, " Username : alice", " IPv4 address : 192.0.2.10",
		" AP name : AP-1F-01", " Radio ID : 1", " Online time : 0days 1hours 33minutes 43seconds")
}

func authDialogue(t *testing.T) []step {
	t.Helper()
	return session(answer(t, h3c.CommandClients, "clients.txt"),
		answer(t, h3c.CommandDot1X, "dot1x.txt"), answer(t, h3c.CommandMAC, "mac.txt"))
}

type lab struct {
	t              *testing.T
	home, settings string
}

// A named environment uses its shared inventory and fleet cache. Standalone
// settings use the controller list and a flat cache next to the settings.
func newLab(t *testing.T, named bool) *lab {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".gatework")
	if err := os.MkdirAll(filepath.Join(dir, "environments"), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := "controllers:\n  - {host: 198.51.100.1, name: AC-1}\n"
	if named {
		cfg = "environment: lab\n"
		write("environments/lab.yml", "inventory: controllers.yml\n")
		write("environments/controllers.yml", "devices:\n  - {id: ac1, name: AC-1, mgmt: 198.51.100.1, platform: h3c_wireless}\n")
	}
	write("wireless.yml", cfg+"cache: {dir: captures, timeout: 10s}\nhistory_days: 7\n")
	write(".env", "NC_DEVICE_USERNAME=ops\nNC_DEVICE_PASSWORD=fixture\nEXPECT_RECORD=invalid\n")
	return &lab{t: t, home: home, settings: filepath.Join(dir, "wireless.yml")}
}

// Every invocation starts a new CLI over the same files. Even calls expected
// to use only saved evidence get a transport that fails on an unexpected dial.
func (l *lab) run(want int, scripts [][]step, args ...string) []byte {
	l.t.Helper()
	d := connectortest.NewDialer(l.t, scripts...)
	var out, diag bytes.Buffer
	args = append(args, "--settings", l.settings, "--json")
	code := cli.Run(l.t.Context(), args, cli.Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &diag, Home: l.home,
		Configure: func(o *bootstrap.Options) { o.Transport, o.DisableRecording = d, true },
	})
	if code != want || len(d.Auth) != len(scripts) {
		l.t.Fatalf("%v: exit %d (want %d), %d sessions (want %d)\n%s\n%s", args, code, want, len(d.Auth), len(scripts), &out, &diag)
	}
	for _, auth := range d.Auth {
		if auth.Username != "ops" {
			l.t.Fatal("controller session did not use the settings credentials")
		}
	}
	return out.Bytes()
}

type document[T any] struct {
	Status    string             `json:"status"`
	Result    T                  `json:"result"`
	Freshness workflow.Freshness `json:"freshness"`
}

func decode[T any](t *testing.T, raw []byte) document[T] {
	t.Helper()
	var d document[T]
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("invalid CLI document: %v\n%s", err, raw)
	}
	return d
}

func receipt(t *testing.T, fresh workflow.Freshness) *cache.Receipt {
	t.Helper()
	if len(fresh.Controllers) != 1 || fresh.Controllers[0].Receipt == nil {
		t.Fatalf("want one controller receipt, got %+v", fresh)
	}
	return fresh.Controllers[0].Receipt
}

func clientCommandReceipt(t *testing.T, r *cache.Receipt) cache.CommandReceipt {
	t.Helper()
	for _, dim := range r.Dimensions {
		if dim.Dimension == wireless.DimensionClients && len(dim.Commands) == 1 && dim.Commands[0].Command == h3c.CommandClients {
			return dim.Commands[0]
		}
	}
	t.Fatalf("missing client command receipt: %+v", r)
	return cache.CommandReceipt{}
}

func fullSweep(t *testing.T) []step {
	t.Helper()
	return session(
		answer(t, h3c.CommandClients, "clients.txt"), answer(t, h3c.CommandDot1X, "dot1x.txt"),
		answer(t, h3c.CommandMAC, "mac.txt"), answer(t, h3c.CommandAccessPoints, "aps.txt"),
		answer(t, h3c.CommandBSS, "bss.txt"), answer(t, h3c.CommandConflicts, "conflicts.txt"),
		answer(t, h3c.CommandBlocked, "blocked.txt"), answer(t, h3c.CommandConfiguration, "config.txt"),
	)
}

func TestLive_collectThenReadStoredEvidence(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	all := fullSweep(t)
	collected := decode[workflow.Collected](t, l.run(cli.ExitOK, [][]step{all}, "collect", "--all")).Result
	if collected.Summary.Requested != 1 || collected.Dimensions["198.51.100.1"][wireless.DimensionClients].Facts != 2 {
		t.Fatalf("collect: %+v", collected)
	}
	find := func(want int, scripts [][]step, flags ...string) document[wireless.Result] {
		t.Helper()
		return decode[wireless.Result](t, l.run(want, scripts, append([]string{"find", "192.0.2.10"}, flags...)...))
	}
	checkAlice := func(doc document[wireless.Result], source cache.Source) cache.CommandReceipt {
		t.Helper()
		got := receipt(t, doc.Freshness)
		if got.Source != source || got.Failure != "" || len(doc.Result.Clients) != 1 || doc.Result.Clients[0].Client == nil || doc.Result.Clients[0].Client.Username != "alice" {
			t.Fatalf("expected Alice from %s, got %+v %+v", source, got, doc.Result)
		}
		return clientCommandReceipt(t, got)
	}
	before := checkAlice(find(cli.ExitOK, nil), cache.SourceStored)
	broken := append(login(), connectortest.Hangup(h3c.CommandClients+"\n"))
	failed := find(cli.ExitIncomplete, [][]step{broken}, "--live")
	r := receipt(t, failed.Freshness)
	attempt := clientCommandReceipt(t, r)
	if r.Failure == "" || attempt.Failure == "" || attempt.Source != cache.SourceCollected || !failed.Result.Empty() {
		t.Fatalf("failed live read returned historical evidence: %+v %+v", r, failed.Result)
	}
	after := checkAlice(find(cli.ExitOK, nil, "--offline"), cache.SourceStored)
	if !before.Digest.Valid() || before.ObservedAt.IsZero() || before.Digest != after.Digest || !before.ObservedAt.Equal(after.ObservedAt) {
		t.Fatalf("saved observation changed after the failed read: %+v -> %+v", before, after)
	}
}

func TestLive_scopedClient(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	loc := decode[struct{ Path, Environment string }](t, l.run(cli.ExitOK, nil, "settings", "show")).Result
	if loc.Path != l.settings || loc.Environment != "lab" {
		t.Fatalf("settings show: %+v", loc)
	}
	const peers = "display wlan client ap AP-1F-01 radio 1 verbose"
	const track = "display wlan mobility roam-track mac-address " + stationMAC
	reads := session(oneStation(readStation),
		answer(t, h3c.CommandDot1X+" user-mac "+stationMAC, "dot1x.txt"),
		plain(h3c.CommandMAC+" user-mac "+stationMAC, "Total connections: 0"),
		answer(t, h3c.CommandAccessPoints, "aps.txt"), answer(t, h3c.CommandConflicts, "conflicts.txt"),
		answer(t, h3c.CommandBlocked, "blocked.txt"), oneStation(peers), answer(t, track, "roamtrack.txt"),
	)
	type panel struct{ View wireless.ClientView }
	doc := decode[[]panel](t, l.run(cli.ExitOK, [][]step{reads}, "client", stationMAC, "--live", "--select", "AC-1"))
	r := receipt(t, doc.Freshness)
	if r.Device.ID != "ac1" || r.Source != cache.SourceCollected || r.Failure != "" || !r.Stored ||
		len(doc.Result) != 1 || doc.Result[0].View.Client == nil || doc.Result[0].View.Client.Username != "alice" || doc.Result[0].View.RadioLoad.Clients != 1 {
		t.Fatalf("station result: %+v %+v", r, doc.Result)
	}
	if !slices.ContainsFunc(r.Dimensions, func(d cache.DimensionReceipt) bool {
		if d.Dimension != wireless.DimensionClients || !d.Status.Complete() || len(d.Commands) != 3 {
			return false
		}
		for i, cmd := range []string{readStation, peers, track} {
			c := d.Commands[i]
			if c.Command != cmd || c.Failure != "" || !c.Digest.Valid() || c.ObservedAt.IsZero() || c.Source != cache.SourceCollected {
				return false
			}
		}
		return true
	}) || len(doc.Freshness.Roaming) != 1 || doc.Freshness.Roaming[0].Records != 2 {
		t.Fatalf("unverified supplemental observations: %+v", doc.Freshness)
	}
	saved := decode[[]panel](t, l.run(cli.ExitOK, nil, "client", stationMAC, "--offline"))
	if receipt(t, saved.Freshness).Source != cache.SourceStored || len(saved.Result) != 1 ||
		saved.Result[0].View.Client == nil || saved.Result[0].View.Client.MAC.H3C() != stationMAC {
		t.Fatalf("stored station result: %+v", saved)
	}
}

func TestLive_reviewApplyAndVerify(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	type review struct {
		ID             evidence.Digest            `json:"plan_id"`
		SavePolicy     int                        `json:"save_policy"`
		SaveProcedures map[string]evidence.Digest `json:"save_procedures"`
		Steps          []struct {
			Step, Action, MAC, Requires string
			Commands                    []string
		}
		Save bool
	}
	plan := decode[review](t, l.run(cli.ExitOK, [][]step{authDialogue(t)}, "change", "--plan", "--action", "block", "alice", "--save", "--live")).Result
	if !plan.ID.Valid() || !plan.Save || plan.SavePolicy != 1 || len(plan.SaveProcedures) != 1 || len(plan.Steps) != 2 || plan.Steps[0].Action != "block" ||
		plan.Steps[0].MAC != stationMAC || !slices.Contains(plan.Steps[0].Commands, "wlan static-blacklist mac-address "+stationMAC) ||
		plan.Steps[1].Action != "kick" || plan.Steps[1].Requires != plan.Steps[0].Step {
		t.Fatalf("review: %+v", plan)
	}
	id := string(plan.ID)
	shown := decode[review](t, l.run(cli.ExitOK, nil, "change", "--show", id)).Result
	if !reflect.DeepEqual(shown, plan) {
		t.Fatalf("stored review: %+v", shown)
	}
	l.run(cli.ExitError, nil, "change", "--apply", id, "--confirm", id[:12])

	listed := plain(h3c.CommandStaticBlacklist, "Total entries: 1", stationMAC+"   permanent")
	block := session(plain(h3c.CommandStaticBlacklist, "Total entries: 0"),
		connectortest.Reply("system-view\n", "system-view\r\nSystem View: return to User View with Ctrl+Z.\r\n[AC-1]"),
		connectortest.Reply("wlan static-blacklist mac-address "+stationMAC+"\n", "wlan static-blacklist mac-address "+stationMAC+"\r\n[AC-1]"),
		connectortest.Reply("return\n", "return\r\n"+prompt), listed,
		plain("save force", "Validating file. Please wait....", "Saved the current configuration to mainboard device successfully."))
	kick := session(oneStation(readStation), plain("reset wlan client mac-address "+stationMAC), plain(readStation, "Total number of clients: 0"))
	doc := decode[bootstrap.AttemptReport](t, l.run(term.ExitUndecided, [][]step{block, kick}, "change", "--apply", id, "--confirm", id))
	report := doc.Result
	facts := report.Facts[plan.Steps[0].Step]
	if doc.Status != "needs_review" || !facts.RuntimeVerified || !facts.SaveAcknowledged || facts.StartupVerified || !facts.SaveProcedure.Valid() {
		t.Fatalf("runtime and save facts: %+v", doc)
	}
	if report.Plan != id || report.Execution == "" || !report.Finished || len(report.Outcomes) != 2 ||
		report.Outcomes[0].Record.Status != apply.StatusVerified || report.Outcomes[0].Saved ||
		report.Outcomes[1].Record.Status != apply.StatusVerified || report.Outcomes[1].Saved {
		t.Fatalf("execution: %+v", report)
	}
	storedReport := decode[bootstrap.AttemptReport](t, l.run(term.ExitUndecided, nil, "change", "--show", report.Execution))
	if storedReport.Status != "needs_review" || !reflect.DeepEqual(storedReport.Result.Facts, report.Facts) {
		t.Fatalf("replayed facts: %+v", storedReport)
	}
	alreadyEffective := [][]step{session(listed), session(plain(readStation, "Total number of clients: 0"))}
	proof := decode[struct{ Steps []bootstrap.StationProof }](t, l.run(term.ExitUndecided,
		alreadyEffective, "change", "--verify", report.Execution))
	if proof.Status != "needs_review" || len(proof.Result.Steps) != 2 || proof.Result.Steps[0].Status != "startup_unverified" ||
		!proof.Result.Steps[0].RuntimeVerified || !proof.Result.Steps[0].SaveAcknowledged || proof.Result.Steps[0].StartupVerified ||
		proof.Result.Steps[1].Status != "verified" {
		t.Fatalf("read-only verification: %+v", proof)
	}
	second := decode[bootstrap.AttemptReport](t, l.run(term.ExitUndecided, nil, "change", "--apply", id, "--confirm", id)).Result
	if second.Plan != id || second.Previous != report.Execution || second.Finished || len(second.Outcomes) != 0 {
		t.Fatalf("attempt was allowed to repeat a pending save: %+v", second)
	}
	stored := decode[struct{ Unknown []string }](t, l.run(cli.ExitIncomplete, nil, "block", "list"))
	if !slices.Equal(stored.Result.Unknown, []string{"ac1"}) || stored.Freshness.Mode != workflow.ModeOffline {
		t.Fatalf("missing stored blacklist: %+v", stored)
	}
	list := decode[struct{ Entries map[wireless.MAC][]string }](t, l.run(cli.ExitOK, [][]step{session(listed)}, "block", "list", "--live")).Result
	mac, err := wireless.ParseMAC(stationMAC)
	if err != nil || !slices.Equal(list.Entries[mac], []string{"ac1"}) {
		t.Fatalf("static blacklist: %+v", list)
	}
}

func TestLive_watchFeedsHistory(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	round := session(answer(t, h3c.CommandClients, "clients.txt"))
	result := decode[struct {
		Status         job.Status
		Rounds, Failed int
	}](t,
		l.run(cli.ExitOK, [][]step{round}, "watch", "--all", "--rounds", "1")).Result
	if result.Status != job.StatusSucceeded || result.Rounds != 1 || result.Failed != 0 {
		t.Fatalf("watch: %+v", result)
	}
	status := decode[struct {
		Days []string  `json:"journal_days"`
		Runs []job.Run `json:"last_runs"`
	}](t, l.run(cli.ExitOK, nil, "status")).Result
	if len(status.Days) != 1 || len(status.Runs) != 1 || status.Runs[0].Job != "clients" || status.Runs[0].Status != job.StatusSucceeded || status.Runs[0].Summary != "1/1 controllers complete" {
		t.Fatalf("persisted watch history: %+v", status)
	}
}
