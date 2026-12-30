package cli_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/cli"
)

func TestLookupFollowUps(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	id := importRuntime(t, home, tunnelExport(t))
	for _, tc := range []struct {
		name            string
		args            []string
		want            []string
		command, result string
	}{
		{"find", []string{"find", "alice"}, []string{"观测时间"}, "client 0200-5e10-0001", "优先结论"},
		{"network", []string{"client", "192.0.2.0/24", "--symptom", "slow", "--since", "2h"}, []string{"无法唯一定位", "wireless client 0600-5e10-0002"}, "client 0200-5e10-0001 --symptom slow --since 2h0m0s", "网速慢"},
		{"multiple APs", []string{"ap", "AP-", "--weak", "20", "--limit", "1"}, []string{"2 条 AP 记录"}, "ap 0200-5e20-0010 --weak 20", "主备"},
		{"idle without MAC", []string{"find", "AP-"}, []string{"AP-2F-01"}, "ap AP-2F-01", "Idle"},
		{"missing AP", []string{"ap", "unknown-lobby"}, []string{"未找到", "观测时间"}, "status", "AC-1"},
		{"missing client", []string{"client", "unknown-user"}, []string{"未找到", "观测时间"}, "status", "AC-1"},
		{"missing find", []string{"find", "unknown-user"}, []string{"未找到", "观测时间"}, "status", "AC-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			scope := []string{"--snapshot", id, "--select", "site=hq", "--exclude", "id=ac2"}
			code, out, diag := labRun(t, home, slices.Concat(tc.args, scope)...)
			if code != cli.ExitOK || !strings.Contains(out, "查询范围") {
				t.Fatalf("exit %d: %s %s", code, out, diag)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q: %s", w, out)
				}
			}
			_, tail, ok := strings.Cut(out, "wireless "+tc.command+" ")
			if !ok {
				t.Fatalf("missing command %q: %s", tc.command, out)
			}
			flags, _, _ := strings.Cut(tail, "\n")
			for _, flag := range []string{"--environment lab", "--snapshot " + id, "--select site=hq", "--exclude id=ac2", "--offline"} {
				if !strings.Contains(flags, flag) || strings.Contains(flags, "--live") {
					t.Fatalf("lost scope %q", flags)
				}
			}
			var stdout, stderr bytes.Buffer
			got := cli.Run(t.Context(), strings.Fields(tc.command+" "+flags), cli.Env{Home: home, Environ: []string{}, Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr})
			if got != cli.ExitOK || !strings.Contains(stdout.String(), tc.result) {
				t.Fatalf("unusable follow-up %q: %d %s %s", tc.command, got, stdout.String(), stderr.String())
			}
		})
	}
}

func TestLookupBareAP(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	id := importRuntime(t, home, tunnelExport(t))
	code, out, diag := labRun(t, home, "AP-1F-01", "--snapshot", id)
	if code != cli.ExitOK || !strings.Contains(out, "主备") || !strings.Contains(out, "影响") || !strings.Contains(out, "历史") {
		t.Fatalf("missing AP context %d: %s %s", code, out, diag)
	}
	code, out, diag = labRun(t, home, "AP-1F-01", "--snapshot", id, "--json")
	var doc struct{ Result wireless.Result }
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.APs) != 1 {
		t.Fatalf("changed lookup JSON %d: %s %s", code, out, diag)
	}
}

func TestLookupRolesRemainDistinct(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	id := importRuntime(t, home, tunnelExport(t))
	// The second station is independently reported by both ACs. Repeated
	// --select flags cannot narrow the existing pair.
	const mac = "0600-5e10-0002"
	code, out, diag := labRun(t, home, "client", mac, "--select", "id=ac1", "--select", "id=ac2", "--snapshot", id)
	if code != cli.ExitOK || strings.Count(out, "wireless client "+mac) != 2 {
		t.Fatalf("missing choices %d: %s %s", code, out, diag)
	}
	for _, host := range []string{"198.51.100.1", "198.51.100.2"} {
		_, tail, ok := strings.Cut(out, "wireless client "+mac+" --exclude ip="+host+" ")
		if !ok {
			t.Fatalf("missing controller-specific follow-up: %s", out)
		}
		line, _, _ := strings.Cut(tail, "\n")
		if !strings.Contains(line, "--select id=ac1 --select id=ac2") || !strings.Contains(line, "--snapshot "+id) {
			t.Fatalf("scope altered: %s", line)
		}
		got, text, errout := labRun(t, home, strings.Fields("client "+mac+" --exclude ip="+host+" "+line)...)
		if got != cli.ExitOK || strings.Contains(text, "("+host+")") || !strings.Contains(text, "已读取 1/1") || !strings.Contains(text, "优先结论") {
			t.Fatalf("ambiguous replay %d: %s %s", got, text, errout)
		}
	}
}

func TestLookupMultipleAPDetails(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	args := []string{"ap", "AP-", "--snapshot", id}
	code, out, diag := labRun(t, home, args...)
	if code != cli.ExitOK || !strings.Contains(out, "--verbose") || strings.Contains(out, "历史  ") || !strings.Contains(out, "AP-2F-01") {
		t.Fatalf("missing compact choice %d: %s %s", code, out, diag)
	}
	code, out, diag = labRun(t, home, append(args, "--verbose")...)
	if code != cli.ExitOK || strings.Count(out, "历史  ") != 2 {
		t.Fatalf("missing expanded panels %d: %s %s", code, out, diag)
	}
}

func TestLookupMixedAPAndStation(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	// This MAC fragment is shared by one client and one AP.
	code, out, diag := labRun(t, home, "0001", "--snapshot", id)
	if code != cli.ExitOK || strings.Contains(out, "优先结论") || !strings.Contains(out, "同时匹配终端和 AP") ||
		!strings.Contains(out, "wireless client 0200-5e10-0001") || !strings.Contains(out, "wireless ap 0200-5e20-0010") {
		t.Fatalf("picked one kind of object %d: %s %s", code, out, diag)
	}
}

func TestLookupAPConflictFollowUp(t *testing.T) {
	t.Parallel()
	home, root := labHome(t, ac1+ac2), tunnelExport(t)
	for _, host := range []string{"198.51.100.1", "198.51.100.2"} {
		quietAP(t, root, host, "Master", 0)
	}
	id := importRuntime(t, home, root)
	code, out, diag := labRun(t, home, "ap", "AP-1F-01", "--abnormal", "--snapshot", id)
	_, tail, ok := strings.Cut(out, "wireless ap ")
	line, _, _ := strings.Cut(tail, "\n")
	if code != cli.ExitOK || !ok || !strings.Contains(line, "--abnormal") || strings.Contains(line, "--exclude") || !strings.Contains(line, "--snapshot "+id) {
		t.Fatalf("conflict evidence lost %d: %s %s", code, out, diag)
	}
	got, text, errout := labRun(t, home, strings.Fields("ap "+line)...)
	if got != cli.ExitOK || strings.Count(text, "结论  主备角色冲突") != 2 {
		t.Fatalf("conflict recurrence %d: %s %s", got, text, errout)
	}
}
