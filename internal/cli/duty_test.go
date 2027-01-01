package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/cli"
)

func TestDutyReadsWithoutStore(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	for _, tc := range []struct {
		cmd   []string
		wants []string
	}{
		{[]string{"coverage"}, []string{"2 台 AC", "AP/射频", "802.1X", "未采", "--verbose"}},
		{[]string{"coverage", "--select", "id=ac1", "--exclude", "id=ac2"}, []string{"1 台 AC", "实际观测", "未采"}},
		{[]string{"redundancy", "--select", "id=ac1"}, []string{"待核实", "wireless coverage", "--select id=ac1"}},
		{[]string{"patrol", "--changes"}, []string{"未完成评估", "不能判断新增或恢复", "wireless coverage"}},
		{[]string{"inspect", "assessment", "list", "--select", "site=hq"}, []string{"wireless coverage", "--select site=hq"}},
	} {
		code, text, diag := labRun(t, home, tc.cmd...)
		for _, want := range tc.wants {
			if code != cli.ExitIncomplete || !strings.Contains(text, want) || strings.Contains(text, "0 对") {
				t.Fatalf("%v want %s: %d %s %s", tc.cmd, want, code, text, diag)
			}
		}
	}
}

func TestDutyCoveragePreview(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	preview := func(text string, want int) []evidence.Dimension {
		t.Helper()
		var args []string
		for line := range strings.Lines(text) {
			if _, cmd, ok := strings.Cut(line, "wireless "); ok && strings.Contains(cmd, "--dry-run") {
				args = strings.Fields(cmd)
			}
		}
		if !slices.Contains(args, "--dry-run") || !slices.Contains(args, "--environment") || slices.Contains(args, "--live") || slices.Contains(args, "--collect") {
			t.Fatalf("expected scoped preview in %q", text)
		}
		code, body, diag := labRun(t, home, append(args, "--json")...)
		var doc struct {
			Operation string
			Result    struct {
				Targets []device.Device
				Plan    struct {
					Dimensions []evidence.Dimension `json:"requested_dimensions"`
					Age        string               `json:"max_age"`
				}
			}
		}
		if code != cli.ExitOK || diag != "" || json.Unmarshal([]byte(body), &doc) != nil || doc.Operation != "wireless.collect.preview" ||
			len(doc.Result.Targets) != want || doc.Result.Plan.Age != "0s" {
			t.Fatalf("preview %v: %d %s %s", args, code, body, diag)
		}
		return doc.Result.Plan.Dimensions
	}
	code, text, diag := labRun(t, home, "coverage")
	if code != cli.ExitIncomplete || !strings.Contains(text, "未采 16") || !slices.Equal(preview(text, 2), wireless.Dimensions()) {
		t.Fatalf("empty history: %d %s %s", code, text, diag)
	}
	_, text, _ = labRun(t, home, "coverage", "--limit", "1")
	if strings.Contains(text, "--all") || !slices.Equal(preview(text, 1), wireless.Dimensions()) {
		t.Fatalf("partial page widened: %s", text)
	}
	_, text, _ = labRun(t, home, "coverage", "--select", "site=hq", "--exclude", "id=ac2")
	if !strings.Contains(text, "--select site=hq") || !strings.Contains(text, "--exclude id=ac2") || !slices.Equal(preview(text, 1), wireless.Dimensions()) {
		t.Fatalf("selection changed: %s", text)
	}
	d := batchController("ac1", "198.51.100.1")
	publishAP(t, home, "saved", d, time.Now().UTC().Add(-time.Minute), cache.SourceCollected, batchAPs)
	_, text, _ = labRun(t, home, "coverage", "--device-key", cache.DeviceKey(d, ""))
	dims := preview(text, 1)
	want := []evidence.Dimension{wireless.DimensionDot1X, wireless.DimensionMAC, wireless.DimensionConflicts, wireless.DimensionBlocked, wireless.DimensionConfiguration}
	if !slices.Equal(dims, want) || !strings.Contains(text, "--select ip=198.51.100.1") {
		t.Fatalf("expected only the five missing tables: %s", text)
	}
}

func TestHealthDryRunScope(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	missing := filepath.Join(home, "missing.env")
	code, text, diag := labRun(t, home, "health", "--collect", "--dry-run", "--select", "site=hq", "--env-file", missing)
	if code != cli.ExitOK || !strings.Contains(text, "不连接设备") || !strings.Contains(text, "AC-1") || strings.Contains(text, "AC-2") {
		t.Fatalf("preview: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, "health", "--dry-run", "--select", "id=absent", "--json")
	var empty struct {
		Status string
		Issues []struct{ Code string }
		Result struct{ Targets []device.Device }
	}
	if code != cli.ExitIncomplete || json.Unmarshal([]byte(text), &empty) != nil || empty.Status != "partial" ||
		len(empty.Issues) == 0 || empty.Issues[0].Code != "inventory_incomplete" || len(empty.Result.Targets) != 0 {
		t.Fatalf("empty preview: %d %s %s", code, text, diag)
	}
	for _, flags := range []string{"", "--all --select id=ac1", "--all --snapshot abc", "--all --live", "--all --max-age=-1m"} {
		args := append([]string{"health", "--dry-run", "--json"}, strings.Fields(flags)...)
		code, text, diag := labRun(t, home, args...)
		var doc struct{ Operation string }
		if code != cli.ExitError || json.Unmarshal([]byte(text), &doc) != nil || doc.Operation != "wireless.collect.preview" {
			t.Fatalf("expected preview error: %v %d %s %s", args, code, text, diag)
		}
	}
	if dirs, err := os.ReadDir(filepath.Join(home, ".gatework")); err != nil || len(dirs) != 1 || dirs[0].Name() != "environments" {
		t.Fatalf("preview changed home: %v %v", dirs, err)
	}
}

func TestDutyReadScopeAndLink(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	at := time.Now().UTC().Add(-time.Minute)
	publishAP(t, home, "saved", batchController("ac1", "198.51.100.1"), at, cache.SourceCollected, batchAPs)
	args := []string{"redundancy", "--select", "id=ac1", "--exclude", "id=ac2"}
	code, text, diag := labRun(t, home, args...)
	if code > cli.ExitIncomplete || !strings.Contains(text, "--collection-id saved") || !strings.Contains(text, "--select id=ac1") || !strings.Contains(text, "--exclude id=ac2") || strings.Contains(text, "198.51.100.2") {
		t.Fatal(code, text, diag)
	}
	code, text, diag = labRun(t, home, append(args, "--json")...)
	var doc struct {
		Result inspect.Page[inspect.Redundancy]
		Next   []inspect.NextAction `json:"next_actions"`
	}
	if code > cli.ExitIncomplete || json.Unmarshal([]byte(text), &doc) != nil || doc.Result.Scope.Devices != 1 || doc.Result.Scope.CollectionID != "saved" || len(doc.Next) != 0 {
		t.Fatal(code, text, diag)
	}
	code, text, diag = labRun(t, home, "coverage", "--limit", "1", "--exclude", "id=other")
	if code != cli.ExitIncomplete || !strings.Contains(text, "coverage --offset 1 --limit 1") || !strings.Contains(text, "--exclude id=other") {
		t.Fatal(code, text, diag)
	}
}

func TestDutyRedundancySettings(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, group, want, verdict string
	}{
		{"single", "{mode: single, devices: [ac1]}", "单 AC", "not_applicable"},
		{"stack", "{mode: stack, devices: [ac1]}", "堆叠逻辑入口", "not_applicable"},
		{"dual", "{mode: dual, devices: [ac1, ac2]}", "当前可见范围不足", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := labHome(t, ac1+ac2)
			d := batchController("ac1", "198.51.100.1")
			publishAP(t, home, "saved", d, time.Now().UTC().Add(-time.Minute), cache.SourceCollected, batchAPs)
			settings := filepath.Join(home, "wireless.yml")
			if err := os.WriteFile(settings, []byte("redundancy: ["+tc.group+"]\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"redundancy", "--settings", settings, "--select", "id=ac1"}
			code, text, diag := labRun(t, home, args...)
			if code != cli.ExitOK || !strings.Contains(text, tc.want) || !strings.Contains(text, "按当前声明") ||
				strings.Contains(text, "ac2") || strings.Contains(text, "198.51.100.2") || strings.Contains(text, "不一致") {
				t.Fatalf("bad scoped output: %d %s %s", code, text, diag)
			}
			code, body, diag := labRun(t, home, append(args, "--json")...)
			var doc struct {
				Result inspect.Page[inspect.Redundancy]
			}
			if code != cli.ExitOK || json.Unmarshal([]byte(body), &doc) != nil || len(doc.Result.Rows) != 1 ||
				len(doc.Result.Rows[0].Expectations) != 1 || strings.Contains(body, `"ac2"`) {
				t.Fatalf("bad scoped JSON: %d %s %s", code, body, diag)
			}
			c := doc.Result.Rows[0].Expectations[0]
			if c.Verdict != tc.verdict || !slices.Equal(c.DeviceKeys, []string{cache.DeviceKey(d, "")}) {
				t.Fatalf("bad expectation: %+v", c)
			}
		})
	}
}
