//go:build scripted

package cli_test

import (
	"strings"
	"testing"

	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/cli"
)

func TestHistoryDisplayUsesAuthorizedPages(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	saved := func() string {
		t.Helper()
		doc := l.run(cli.ExitOK, [][]step{fullSweep(t)}, "health", "--collect", "--all")
		return decode[health.Report](t, doc).Result.CollectionID
	}
	read := func(want int, args ...string) string {
		t.Helper()
		code, text, diag := labRun(t, l.home, append(args, "--settings", l.settings)...)
		if code != want || strings.HasPrefix(text, "{") {
			t.Fatalf("args %v exit %d stdout %s stderr %s", args, code, text, diag)
		}
		return text
	}
	before := saved()
	out := read(cli.ExitOK, "inspect", "assessment", "list")
	if !strings.Contains(out, "缺少基线") || !strings.Contains(out, before) {
		t.Fatalf("single assessment: %s", out)
	}
	after := saved()
	out = read(cli.ExitOK, "inspect", "assessment", "list", "--limit", "1", "--select", "id=ac1")
	if !strings.Contains(out, after) || strings.Contains(out, before) || !strings.Contains(out, "--offset 1") ||
		!strings.Contains(out, "--select") || !strings.Contains(out, "id=ac1") || !strings.Contains(out, "--environment lab") {
		t.Fatalf("next page lost selected scope: %s", out)
	}
	args := []string{"inspect", "risk", "compare", "--before", before, "--after", after, "--rule", string(health.RuleRadioBusy)}
	out = read(cli.ExitOK, args...)
	if !strings.Contains(out, "持续 1") || !strings.Contains(out, "wireless.radio_busy") || !strings.Contains(out, after) {
		t.Fatalf("missing comparison: %s", out)
	}
	p := decode[inspect.Page[inspect.Transition]](t, l.run(cli.ExitOK, nil, args...))
	if p.Status != "ok" || len(p.Result.Rows) != 1 || p.Result.Rows[0].State != "persistent" || len(p.Result.Observations) != 2 {
		t.Fatalf("machine projection changed: %+v", p)
	}
	out = read(cli.ExitIncomplete, "inspect", "risk", "compare", "--before", "missing", "--after", after)
	if !strings.Contains(out, "缺少基线") || !strings.Contains(out, "wireless inspect assessment list") {
		t.Fatalf("missing baseline hidden: %s", out)
	}
	out = read(cli.ExitOK, "timeline", "0200-5eff-fffe", "--since", "1h")
	if !strings.Contains(out, "未见关联") || !strings.Contains(out, "--include-absent") {
		t.Fatalf("missing absence drill-down: %s", out)
	}
	out = read(cli.ExitIncomplete, "trend", "--group-by", "ssid", "--top", "1")
	if !strings.Contains(out, "缺少基线") || !strings.Contains(out, "下一步") {
		t.Fatalf("missing trend baseline: %s", out)
	}
}

func TestHistoryRecoveryRequiresSameHardware(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	save := func(usage, serial string) string {
		t.Helper()
		steps := fullSweep(t)
		repl := strings.NewReplacer(": 82\r\n", ": "+usage+"\r\n", "SN0001", serial)
		for i := range steps {
			steps[i].Send = repl.Replace(steps[i].Send)
		}
		doc := l.run(cli.ExitOK, [][]step{steps}, "health", "--collect", "--all")
		return decode[health.Report](t, doc).Result.CollectionID
	}
	before := save("82", "SN0001")
	for _, tc := range []struct {
		serial, want string
	}{
		{"SN0001", "已恢复 1"},
		{"SN0003", "硬件已变化"},
	} {
		after := save("10", tc.serial)
		code, text, diag := labRun(t, l.home, "--settings", l.settings, "inspect", "risk", "compare",
			"--before", before, "--after", after, "--rule", string(health.RuleRadioBusy))
		if code != cli.ExitOK || !strings.Contains(text, tc.want) ||
			(tc.serial != "SN0001" && strings.Contains(text, "已恢复 1")) {
			t.Fatalf("serial=%s exit=%d stdout=%s stderr=%s", tc.serial, code, text, diag)
		}
	}
}

// Idle registrations often have a serial but no MAC until their first Run.
// A name or a placeholder serial alone must never close the original alert.
func TestHistoryAPRegistrationEvidence(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	save := func(serial, state, mac string) string {
		t.Helper()
		steps := fullSweep(t)
		repl := strings.NewReplacer("SN0002", serial, ": Idle\r\n", ": "+state+"\r\n",
			"MAC address                   : Not configured", "MAC address                   : "+mac)
		for i := range steps {
			steps[i].Send = repl.Replace(steps[i].Send)
		}
		code := cli.ExitOK
		if state == "Run" {
			// The newly running AP has no echo or radio measurements.
			code = cli.ExitIncomplete
		}
		doc := l.run(code, [][]step{steps}, "health", "--collect", "--all")
		return decode[health.Report](t, doc).Result.CollectionID
	}
	check := func(before, after, want string) {
		t.Helper()
		args := []string{"inspect", "risk", "compare", "--before", before, "--after", after, "--rule", string(health.RuleAPNotRunning)}
		p := decode[inspect.Page[inspect.Transition]](t, l.run(cli.ExitOK, nil, args...)).Result
		if len(p.Rows) != 1 || p.Rows[0].State != want || len(p.Observations) != 2 {
			t.Errorf("want one %s AP transition, got %+v", want, p.Rows)
		}
	}
	const noMAC = "Not configured"
	before := save("SN0002", "Idle", noMAC)
	after := save("SN0002", "Run", "0200-5e20-0020")
	check(before, after, "resolved")
	check(after, save("SN0002", "Idle", noMAC), "new")
	check(save("000000", "Idle", noMAC), save("000000", "Run", noMAC), "incomparable")
}

func TestHistoryAPRegistrationRejectsContradictions(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	collect := func(code int, steps []step) string {
		t.Helper()
		doc := l.run(code, [][]step{steps}, "health", "--collect", "--all")
		return decode[health.Report](t, doc).Result.CollectionID
	}
	before := collect(cli.ExitOK, fullSweep(t))
	const field = "MAC address                   : "
	const first = "0200-5e20-0010"
	for _, tc := range []struct {
		name  string
		edits []string
	}{
		{"count drift", []string{field + "Not configured", field + "0200-5e20-0020", "Total number of APs: 2", "Total number of APs: 3"}},
		{"invalid MAC", []string{field + "Not configured", field + "0200-5e20-00zz"}},
		// AP 2 takes AP 1's MAC. Both inventories are unique in isolation.
		{"different owner", []string{field + "Not configured", field + first, field + first, field + "0200-5e20-0030"}},
	} {
		steps := fullSweep(t)
		repl := strings.NewReplacer(append([]string{": Idle\r\n", ": Run\r\n"}, tc.edits...)...)
		for i := range steps {
			steps[i].Send = repl.Replace(steps[i].Send)
		}
		after := collect(cli.ExitIncomplete, steps)
		args := []string{"inspect", "risk", "compare", "--before", before, "--after", after, "--rule", string(health.RuleAPNotRunning)}
		page := decode[inspect.Page[inspect.Transition]](t, l.run(cli.ExitOK, nil, args...)).Result
		var found bool
		for _, row := range page.Rows {
			if row.State == "resolved" {
				t.Errorf("%s: reported recovery on contradictory hardware", tc.name)
			}
			if row.Before != nil && row.Before.Status == "fail" {
				found = row.State == "incomparable" && row.Reason != "" && row.Before.ObservationID != ""
			}
		}
		if !found {
			t.Errorf("%s: missing unresolved original failure: %+v", tc.name, page.Rows)
		}
	}
}
