package operator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	op "github.com/gatework/netops/operator"
)

func TestCatalogCapabilities(t *testing.T) {
	t.Parallel()
	bound := OperationsForEnvironment("lab", t.TempDir())
	if len(bound) != 42 {
		t.Fatalf("got %d tools", len(bound))
	}
	for _, item := range bound {
		fields, _ := item.InputSchema["properties"].(map[string]any)
		for _, name := range []string{"environment", "settings", "env-file", "cache-dir", "journal", "live", "output", "offline", "confirm"} {
			if _, ok := fields[name]; ok {
				t.Errorf("%s exposes %s", item.ID, name)
			}
		}
		if strings.HasSuffix(item.ID, ".live") && item.Effect != "collect" {
			t.Errorf("live grant %s = %s", item.ID, item.Effect)
		}
	}
	for _, item := range Operations() {
		if item.ID != "wireless.watch" {
			continue
		}
		f, _ := item.InputSchema["properties"].(map[string]any)
		rounds, _ := f["rounds"].(map[string]any)
		if _, ok := rounds["minimum"]; ok || f["environment"] == nil {
			t.Fatal("stdio watch lost its session contract")
		}
	}
	for _, tc := range []struct {
		id   string
		args map[string]any
	}{
		{"change.verify", map[string]any{"reference": strings.Repeat("a", 64)}},
		{"watch", map[string]any{"rounds": 0}},
		{"change.plan", map[string]any{"action": "block"}},
		{"change.plan", map[string]any{"action": "kick", "targets": []any{"--apply"}}},
		{"collect", map[string]any{"dry-run": true, "export": true}},
		{"settings.validate", map[string]any{"file": "../hidden"}},
		{"collect.preview", map[string]any{"environment": "other"}},
	} {
		i := slices.IndexFunc(bound, func(o op.Operation) bool { return o.ID == "wireless."+tc.id })
		doc, err := bound[i].Invoke(t.Context(), tc.args)
		if err != nil || doc["status"] != "invalid" {
			t.Errorf("%s = %v, %v", tc.id, doc, err)
		}
	}
}

func TestImportConfinementAndTimes(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "captures"), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "captures", "AC.cfg")
	if err := os.WriteFile(file, []byte("capture"), 0600); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_700_000_000, 0)
	if err := os.Chtimes(file, at, at); err != nil {
		t.Fatal(err)
	}
	a := artifacts{root: root}
	defer a.close()
	copied, err := a.input(t.Context(), "captures", true)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(copied, "AC.cfg"))
	if err != nil || !info.ModTime().Equal(at) {
		t.Fatalf("evidence mtime %v, %v", info, err)
	}
	if err := os.Symlink("captures", filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{file, "../AC.cfg", "alias/AC.cfg", "captures"} {
		if _, err := a.input(t.Context(), name, false); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if err := os.Symlink(file, filepath.Join(root, "captures", "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.input(t.Context(), "captures", true); err == nil {
		t.Fatal("accepted a linked capture")
	}
}

func TestPartialCollectionPublishesReplayDirectory(t *testing.T) {
	t.Parallel()
	c := invocation{files: artifacts{root: t.TempDir()}}
	defer c.files.close()
	out, err := c.files.output()
	if err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(out, "run")
	if err := os.Mkdir(run, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(run, name), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("capture.txt")
	result, err := json.Marshal(map[string]string{"path": run})
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{"result": json.RawMessage(result), "status": "incomplete"}
	if completedExport(doc["result"], c.files.work) {
		t.Fatal("unfinished collection marked publishable")
	}
	write("collection.json")
	got, err := c.finish(t.Context(), doc)
	if err != nil {
		t.Fatal(err)
	}
	rep, _ := got["result"].(map[string]any)
	dir, _ := rep["path"].(string)
	if !validRef(dir) || got["status"] != "incomplete" {
		t.Fatal(got)
	}
	for _, f := range []string{"collection.json", "capture.txt"} {
		if _, err := os.Stat(filepath.Join(c.files.root, dir, f)); err != nil {
			t.Fatal(err)
		}
	}
}
