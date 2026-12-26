package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/cli"
)

type actionDocument struct {
	Result struct {
		ID        string `json:"plan_id"`
		Selection bootstrap.StationSelection
		Steps     []struct{ Action, Controller string }
	}
}

func TestChangeDoesNotReintroduceExcludedControllers(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "wireless.yml")
	const cfg = "controllers:\n  - {id: first, host: 198.51.100.1, name: inventory-one}\n"
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	root := snapshotRoot(t)
	for _, kind := range []string{"block", "unblock"} {
		for _, flag := range []string{"--json", "--format=text"} {
			dir := t.TempDir()
			code, out, diag := run(t, "change", "--plan", "--action", kind, "0200-5e10-0001",
				"--offline", "--cache-dir", cacheRoot(root), "--settings", path,
				"--exclude", "hostname=AC-1", "--journal", dir, flag)
			if code != cli.ExitIncomplete || strings.Contains(out, "static-blacklist") {
				t.Fatalf("excluded alias: %d %s %s", code, out, diag)
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
				t.Fatal("issued a plan for an excluded AC", files, err)
			}
		}
	}
}

func TestChangeFixedSnapshotScope(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	id := importRuntime(t, home, snapshotRoot(t), "--select", "id=ac1")
	for _, tc := range []struct {
		input, selector string
		steps           int
	}{
		{"0200-5e10-0001", "", 2},
		{"0200-5e10-0001", "id=ac2", 0},
		{"alice", "", 0},
		{"alice", "id=ac1", 2},
	} {
		args := []string{"change", "--plan", "--action", "block", tc.input, "--snapshot", id, "--json", "--all"}
		if tc.selector != "" {
			args = append(args, "--select", tc.selector)
		}
		code, out, diag := labRun(t, home, args...)
		if tc.steps == 0 {
			if code != cli.ExitIncomplete || strings.Contains(out, "plan_id") {
				t.Fatalf("incomplete scope %v: %d %s %s", tc, code, out, diag)
			}
			continue
		}
		var doc actionDocument
		if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.Steps) != tc.steps {
			t.Fatalf("scope %v: %d %s %s", tc, code, out, diag)
		}
		impact := doc.Result.Selection.Impact
		if len(impact) != tc.steps || impact[0].Association != "associated" || !impact[0].Reversible || impact[1].Expected != "disconnect" || impact[1].Reversible {
			t.Fatalf("missing irreversible dependent kick: %+v", impact)
		}
		code, stored, diag := labRun(t, home, "change", "--show", doc.Result.ID, "--json")
		var review actionDocument
		if code != cli.ExitOK || json.Unmarshal([]byte(stored), &review) != nil || !reflect.DeepEqual(impact, review.Result.Selection.Impact) {
			t.Fatalf("impact changed on offline review: %d %s %s", code, stored, diag)
		}
		for _, step := range doc.Result.Steps {
			if !strings.Contains(step.Controller, "198.51.100.1") {
				t.Fatal("unexpected controller", step)
			}
		}
	}
}

func TestChangeTypedBlockWithNoCache(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	code, out, diag := labRun(t, home, "change", "--plan", "--action", "block", "0200-5e10-0001", "--offline", "--json")
	var doc actionDocument
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.Steps) != 2 ||
		!slices.Equal(doc.Result.Selection.UnknownOnline, []string{"198.51.100.1", "198.51.100.2"}) {
		t.Fatalf("typed block %d %s %s", code, out, diag)
	}
	if len(doc.Result.Selection.Impact) != 2 {
		t.Fatalf("missing controller impact: %+v", doc.Result.Selection)
	}
	for _, impact := range doc.Result.Selection.Impact {
		if impact.Association != "unknown" || impact.StaticList != "unknown" || impact.Expected != "recheck" {
			t.Fatalf("assumed state without evidence: %+v", impact)
		}
	}
	for _, step := range doc.Result.Steps {
		if step.Action != "block" {
			t.Fatal("unexpected kick without client evidence", step)
		}
	}
	code, out, diag = labRun(t, home, "change", "--show", doc.Result.ID)
	if code != cli.ExitOK || !strings.Contains(out, "在线状态未知") {
		t.Fatalf("review %d %s %s", code, out, diag)
	}
	code, out, diag = labRun(t, home, "change", "--plan", "--action", "kick", "0200-5e10-0001", "--offline")
	if code != cli.ExitIncomplete || strings.Contains(out, "reset wlan") {
		t.Fatalf("kick %d %s %s", code, out, diag)
	}
}
