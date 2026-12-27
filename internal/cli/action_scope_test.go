package cli_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestChangeRejectsConflictingControllerEvidence(t *testing.T) {
	t.Parallel()
	root := snapshotRoot(t)
	st, err := snapshot.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	c, ok, err := st.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	for i := range c.Outputs {
		c.Outputs[i].Identity = cache.IdentityMismatch
		c.Outputs[i].CollectionID = "wrong-ac"
	}
	if err := st.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ kind, target string }{
		{"block", "alice"}, {"kick", "alice"}, {"block", "0200-5e10-0001"}, {"unblock", "192.0.2.10"},
	} {
		dir := t.TempDir()
		code, out, diag := run(t, "change", "--plan", "--action", tc.kind, tc.target, "--offline", "--cache-dir", cacheRoot(root), "--journal", dir, "--json")
		var doc struct {
			Result   struct{ Issues []struct{ Code string } }
			Evidence struct {
				Controllers []struct{ Receipt cache.Receipt }
			}
		}
		if code != cli.ExitIncomplete || json.Unmarshal([]byte(out), &doc) != nil ||
			len(doc.Result.Issues) != 1 || doc.Result.Issues[0].Code != "identity_mismatch" ||
			len(doc.Evidence.Controllers) != 1 || doc.Evidence.Controllers[0].Receipt.Identity != cache.IdentityMismatch ||
			strings.Contains(out, "plan_id") {
			t.Fatalf("%+v: exit=%d %s %s", tc, code, out, diag)
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
			t.Fatalf("issued plan from conflicting observations: %v %v", files, err)
		}
	}
	code, out, diag := run(t, "find", "alice", "--offline", "--cache-dir", cacheRoot(root), "--json")
	// Preserve the receipt for investigation. The foreign controller's client
	// table cannot establish a match, even in a read-only query.
	if code != cli.ExitIncomplete || strings.Contains(out, "alice") || !strings.Contains(out, `"identity":"mismatch"`) || !strings.Contains(out, `"status":"partial"`) || !strings.Contains(out, `"clients":[]`) {
		t.Fatalf("lost read-only diagnostics: exit=%d %s %s", code, out, diag)
	}
}

func TestChangeDoesNotTrustForeignConfiguration(t *testing.T) {
	t.Parallel()
	for _, identity := range []cache.IdentityStatus{cache.IdentityMatched, cache.IdentityMismatch} {
		root := snapshotRoot(t)
		st, err := snapshot.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		c, ok, err := st.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		for i := range c.Outputs {
			o := &c.Outputs[i]
			if o.Command == h3c.CommandConfiguration {
				o.Identity, o.CollectionID = identity, "config-ac"
				o.Raw = "#\nwlan static-blacklist mac-address 0200-5e10-0001\n#\nreturn"
			}
		}
		if err := st.Save(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		home := labHome(t, ac1)
		id := importRuntime(t, home, root)
		code, out, diag := labRun(t, home, "change", "--plan", "--action", "block", "alice", "--snapshot", id, "--json")
		var doc actionDocument
		if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil || doc.Result.ID == "" || len(doc.Result.Selection.Impact) != 2 {
			t.Fatalf("configuration %s: exit=%d %s %s", identity, code, out, diag)
		}
		impact := doc.Result.Selection.Impact[0]
		if impact.Association != "associated" || doc.Result.Selection.Impact[1].Expected != "disconnect" {
			t.Fatal("optional evidence changed station association")
		}
		if identity == cache.IdentityMismatch {
			if impact.StaticList != "unknown" || impact.Expected != "recheck" || !impact.ConfigurationAt.IsZero() || impact.ConfigurationDigest != "" {
				t.Fatalf("foreign configuration influenced plan: %+v", impact)
			}
		} else if impact.StaticList != "listed" || impact.Expected != "already_satisfied" || impact.ConfigurationAt.IsZero() || !impact.ConfigurationDigest.Valid() {
			t.Fatalf("lost matched configuration: %+v", impact)
		}
	}
}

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

func TestChangePlanFailureProjection(t *testing.T) {
	t.Parallel()
	source := snapshotRoot(t)
	for _, tc := range []struct{ kind, target, reason string }{
		{"block", "not-an-inventory-user", "no_candidate"},
		{"block", "5e10", "multiple_candidates"},
		{"kick", "0200-5e10-00ff", "no_online_association"},
	} {
		for _, flag := range []string{"--json", "--format=json"} {
			dir := t.TempDir()
			code, out, diag := run(t, "change", "--plan", "--action", tc.kind, tc.target, "--offline", "--cache-dir", cacheRoot(source), "--journal", dir, flag)
			var d struct {
				Status string
				Issues []struct{ Code string }
				Result struct {
					Issues []struct {
						Code string
						Next string `json:"next"`
					}
				}
			}
			if code != cli.ExitIncomplete || json.Unmarshal([]byte(out), &d) != nil || d.Status != "failed" ||
				len(d.Issues) != 1 || d.Issues[0].Code != tc.reason || len(d.Result.Issues) != 1 ||
				d.Result.Issues[0].Code != tc.reason || d.Result.Issues[0].Next == "" ||
				strings.Contains(out, "plan_id") || strings.Contains(out, "not-an-inventory-user") || strings.Contains(diag, "not-an-inventory-user") {
				t.Fatalf("%v %s: exit=%d %s %s", tc, flag, code, out, diag)
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 0 {
				t.Fatalf("rejected plan wrote to journal: %v %v", files, err)
			}
		}
	}
}
