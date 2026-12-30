package cli_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gatework/wireless/internal/cli"
)

func TestShiftFiltersKeepRawFindingsAndExit(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	id := importRuntime(t, home, tunnelExport(t))
	check := func(want int, args ...string) string {
		t.Helper()
		code, out, diag := labRun(t, home, append([]string{"health", "--snapshot", id}, args...)...)
		if code != want {
			t.Fatalf("%v got %d: %s %s", args, code, out, diag)
		}
		return out
	}
	out := check(cli.ExitOK, "--limit", "1")
	if !strings.Contains(out, "AP 未运行 2 条，涉及 1 台 AP") || !strings.Contains(out, "已显示 1/") || !strings.Contains(out, "固定快照") {
		t.Fatal(out)
	}
	out = check(cli.ExitFindings, "--focus", "rf", "--severity", "high", "--fail-on", "high")
	if !strings.Contains(out, "没有匹配告警") || !strings.Contains(out, "达到 --fail-on high") || strings.Contains(out, "AP 未处于 Run 状态") {
		t.Fatal(out)
	}
	out = check(cli.ExitOK, "--focus", "ap", "--severity", "high", "--detail", "--limit", "0")
	if strings.Count(out, "wireless.ap_not_running") != 2 || strings.Count(out, "两端均为空闲登记") != 2 || !strings.Contains(out, "access_points") || strings.Contains(out, "可清理配置") {
		t.Fatal(out)
	}
	out = check(cli.ExitOK, "--focus", "redundancy", "--detail", "--limit", "1")
	if !strings.Contains(out, "空闲双登记  198.51.100.1 / 198.51.100.2") {
		t.Fatal(out)
	}
	out = check(cli.ExitOK, "--focus", "evidence")
	if !strings.Contains(out, "漫游历史不足 2") || !strings.Contains(out, "wireless status") || !strings.Contains(out, "--snapshot "+id) {
		t.Fatal(out)
	}
	var full, filtered struct{ Result json.RawMessage }
	if err := json.Unmarshal([]byte(check(cli.ExitOK, "--json")), &full); err != nil {
		t.Fatal(err)
	}
	err := json.Unmarshal([]byte(check(cli.ExitFindings, "--json", "--focus", "security", "--severity", "info", "--limit", "1", "--fail-on", "high")), &filtered)
	if err != nil || len(full.Result) == 0 || !bytes.Equal(full.Result, filtered.Result) {
		t.Fatalf("filtered an original machine assessment: %v", err)
	}
}

func TestShiftRejectsInvalidFlagsBeforeConfig(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"health", "--focus", "all"}, {"health", "--severity", "severe"}, {"health", "--focus="}, {"health", "--severity="}, {"auth", "--method", "invalid"}} {
		code, out, diag := run(t, append(args, "--live", "--settings", "unreadable-test-settings.yaml")...)
		if code != cli.ExitError || !strings.Contains(diag, strings.Split(args[1], "=")[0]) || strings.Contains(diag, "unreadable-test-settings") {
			t.Fatalf("%s: %d %q %q", args, code, out, diag)
		}
	}
}

func TestShiftSessionAndSignalEvidence(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"auth", "--method", "dot1x", "--user", "alice"}, "授权 VLAN 差异 1"},
		{[]string{"rf"}, "繁忙 1/2"},
		{[]string{"ap", "--state", "idle"}, "观测时间"},
		{[]string{"auth"}, "观测时间"},
		{[]string{"conflicts"}, "观测时间"},
		{[]string{"summary"}, "已知状态在线率 50.0%"},
		{[]string{"conflicts"}, "未见多占"},
		{[]string{"health", "--select", "id=ac1", "--exclude", "id=ac2"}, "--select id=ac1 --exclude id=ac2 --snapshot " + id + " --offline"},
	} {
		code, out, diag := labRun(t, home, append(tc.args, "--snapshot", id)...)
		if code != cli.ExitOK || !strings.Contains(out, tc.want) {
			t.Errorf("%s: %d want %s got %s %s", tc.args, code, tc.want, out, diag)
		}
	}
}

func TestShiftRoleConflictRanksAheadOfHealthyPairs(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	root := tunnelExport(t)
	quietAP(t, root, "198.51.100.1", "Master", 0)
	id := importRuntime(t, home, root)
	code, out, diag := labRun(t, home, "health", "--focus", "redundancy", "--detail", "--limit", "1", "--snapshot", id)
	if code != cli.ExitOK || strings.Count(out, "同角色待核实 master  198.51.100.1 / 198.51.100.2") != 1 || !strings.Contains(out, "同角色冲突 1 对") {
		t.Fatalf("lost conflict: %d %s %s", code, out, diag)
	}
}

func TestShiftPreviewIsLocalAndNarrow(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	code, out, diag := labRun(t, home, "status", "--select", "site=hq", "--exclude", "id=ac2", "--offline")
	_, preview, ok := strings.Cut(out, "wireless collect ")
	if !ok || code != cli.ExitIncomplete || strings.Contains(out, "198.51.100.2") {
		t.Fatalf("scope: %d %s %s", code, out, diag)
	}
	preview, _, _ = strings.Cut(preview, "\n")
	if !strings.Contains(preview, "--dry-run --dimension") || !strings.Contains(preview, "--select ip=198.51.100.1 --exclude id=ac2") || strings.Contains(preview, "--all") {
		t.Fatal(preview)
	}
	code, out, diag = labRun(t, home, append([]string{"collect"}, strings.Fields(preview)...)...)
	if code != cli.ExitOK || !strings.Contains(out, "198.51.100.1") || strings.Contains(out, "198.51.100.2") {
		t.Fatalf("preview: %d %s %s", code, out, diag)
	}
}
