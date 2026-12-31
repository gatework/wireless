package operator

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/store/artifact"
)

func TestManagedCollectionBindsControllerAddresses(t *testing.T) {
	t.Parallel()
	requested := []netip.Addr{netip.MustParseAddr("192.0.2.20")}
	for _, tc := range []struct {
		ops   []op.Operation
		bound bool
	}{{OperationsForEnvironment("lab", t.TempDir()), true}, {Operations(), false}} {
		for _, item := range tc.ops {
			_, frozen := item.FreezeAddresses(t.Context(), requested)
			want := tc.bound && (item.ID == "wireless.collect" || item.ID == "wireless.watch")
			if frozen != want {
				t.Errorf("%s (bound=%v): frozen=%v, want %v", item.ID, tc.bound, frozen, want)
			}
		}
	}
}

func TestCatalogCapabilities(t *testing.T) {
	t.Parallel()
	bound := OperationsForEnvironment("lab", t.TempDir())
	open := Operations()
	replaytest.Catalog(t, open, bound, 75)
	for index, catalog := range [][]op.Operation{open, bound} {
		if !slices.ContainsFunc(catalog, func(i op.Operation) bool {
			grant, scope := i.ManagedAccess()
			return i.ID == "wireless.review" && i.Effect == "read" && (index == 0 || grant == "read" && scope == "device_filter") && op.InputValidator(i.InputSchema)(map[string]any{"live": true}) != nil
		}) {
			t.Fatal("wireless review requires a read-only device filter")
		}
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
	for _, item := range open {
		if item.ID != "wireless.watch" {
			continue
		}
		f, _ := item.InputSchema["properties"].(map[string]any)
		rounds, _ := f["rounds"].(map[string]any)
		if rounds["minimum"] != 1 || rounds["default"] != 1 || f["environment"] == nil {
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
	a := artifact.New(root, "wireless", artifact.Options{PreserveTimes: true})
	defer a.Close()
	copied, err := a.Stage(t.Context(), "captures", artifact.DirectoryOnly)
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
		if _, err := a.Stage(t.Context(), name, artifact.FileOnly); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if err := os.Symlink(file, filepath.Join(root, "captures", "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Stage(t.Context(), "captures", artifact.DirectoryOnly); err == nil {
		t.Fatal("accepted a linked capture")
	}
}

func TestPartialCollectionPublishesReplayDirectory(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	c := invocation{files: artifact.New(root, "wireless", artifact.Options{PreserveTimes: true})}
	defer c.files.Close()
	out, err := c.files.CreateOutputDir()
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
	doc := map[string]any{"result": json.RawMessage(result), "status": "partial"}
	if completedExport(doc["result"], c.files.WorkDir()) {
		t.Fatal("unfinished collection marked publishable")
	}
	write("collection.json")
	got, err := c.finish(t.Context(), doc)
	if err != nil {
		t.Fatal(err)
	}
	rep, _ := got["result"].(map[string]any)
	dir, _ := rep["path"].(string)
	if !artifact.ValidRef(dir) || got["status"] != "partial" {
		t.Fatal(got)
	}
	for _, f := range []string{"collection.json", "capture.txt"} {
		if _, err := os.Stat(filepath.Join(root, dir, f)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSettingsImportHandoffIncludesInputs(t *testing.T) {
	t.Parallel()
	items := OperationsForEnvironment("lab", t.TempDir())
	registry, err := op.NewRegistry(items)
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"file": "drafts/radio plan.yml", "replace": true}
	doc, err := registry.Call(t.Context(), "wireless.settings.import", args, nil)
	if err != nil {
		t.Fatal(err)
	}
	result, ok := doc["result"].(map[string]any)
	if !ok {
		t.Fatalf("expected handoff, got %v", doc)
	}
	argv, _ := result["cli"].([]string)
	want := []string{"wireless", "settings", "import", "--environment", "lab", "--replace=true", "--", "drafts/radio plan.yml"}
	if !slices.Equal(argv, want) {
		t.Fatalf("argv=%v, expected %v", argv, want)
	}
}

func TestTrendIsHistoryOnly(t *testing.T) {
	t.Parallel()
	for _, catalog := range [][]op.Operation{Operations(), OperationsForEnvironment("lab", t.TempDir())} {
		found := false
		for _, item := range catalog {
			if item.ID == "wireless.trend.live" {
				t.Error("live trend grant")
			}
			if item.ID != "wireless.trend" {
				continue
			}
			found = true
			props, _ := item.InputSchema["properties"].(map[string]any)
			if item.Effect != "read" || props["since"] == nil || props["top"] == nil || props["snapshot"] != nil || props["live"] != nil || props["group-by"] == nil && props["group_by"] == nil {
				t.Errorf("unexpected trend contract %q: %v", item.Effect, props)
			}
		}
		if !found {
			t.Fatal("missing trend operation")
		}
	}
}

func TestTimelineIsHistoryOnly(t *testing.T) {
	t.Parallel()
	for _, catalog := range [][]op.Operation{Operations(), AssistantOperations(), OperationsForEnvironment("lab", t.TempDir())} {
		found := false
		for _, item := range catalog {
			switch item.ID {
			case "wireless.timeline.live":
				t.Error("unexpected live timeline")
			case "wireless.timeline":
				found = true
				props, _ := item.InputSchema["properties"].(map[string]any)
				absent, _ := props["include-absent"].(map[string]any)
				if item.Effect != "read" || props["since"] == nil || absent["type"] != "boolean" || props["target"] == nil || props["snapshot"] != nil || props["live"] != nil {
					t.Errorf("unexpected timeline contract %q: %v", item.Effect, props)
				}
			}
		}
		if !found {
			t.Fatal("missing timeline operation")
		}
	}
}

func TestLinkedChangeOnlyHandsOffToCLI(t *testing.T) {
	t.Parallel()
	for _, catalog := range [][]op.Operation{Operations(), OperationsForEnvironment("lab", t.TempDir())} {
		found := false
		for _, item := range catalog {
			if review, execute := item.ManagedChange(); review != nil || execute != nil {
				t.Fatalf("linked callbacks on %s", item.ID)
			}
			if item.ID == "wireless.change.apply" {
				found = true
				if item.Effect != "operator_cli" {
					t.Fatalf("effect %s", item.Effect)
				}
			}
		}
		if !found {
			t.Fatal("missing change handoff")
		}
	}
}

func TestLiveAssistantRequiresControllerSelection(t *testing.T) {
	t.Parallel()
	for _, items := range [][]op.Operation{AssistantOperations(), OperationsForEnvironment("lab", t.TempDir())} {
		var count int
		for _, item := range items {
			if !strings.HasSuffix(item.ID, ".live") {
				continue
			}
			count++
			args := map[string]any{}
			required, _ := item.InputSchema["required"].([]string)
			if slices.Contains(required, "target") {
				args["target"] = "02:00:5e:10:00:01"
			}
			validate := op.InputValidator(item.InputSchema)
			for _, sel := range [][]string{nil, {}, {" "}, {""}} {
				if sel != nil {
					args["select"] = sel
				}
				if validate(args) == nil {
					t.Errorf("%s permits empty scope %v", item.ID, sel)
				}
			}
			args["select"] = []string{"id=ac1"}
			if err := validate(args); err != nil {
				t.Fatalf("%s lost a bounded read: %v", item.ID, err)
			}
		}
		if count != 11 {
			t.Fatalf("review live operations count: %d", count)
		}
	}
}

func TestStatusContractsIncludeCacheWindows(t *testing.T) {
	lab(t)
	reg, err := op.NewRegistry(OperationsForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"wireless.status", "wireless.cache.status"} {
		doc, err := reg.Call(t.Context(), name, map[string]any{}, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		body, err := json.Marshal(doc["result"])
		if err != nil || !strings.Contains(string(body), "\"windows\"") {
			t.Errorf("%s missing freshness windows: %s (%v)", name, body, err)
		}
		if err := reg.ValidateResult(name, doc); err != nil {
			t.Errorf("%s rejected its own response: %v", name, err)
		}
	}
}

func TestAPSelectorsInQueryCatalog(t *testing.T) {
	t.Parallel()
	for _, ops := range [][]op.Operation{Operations(), AssistantOperations(), OperationsForEnvironment("lab", t.TempDir())} {
		found := 0
		for _, item := range ops {
			switch item.ID {
			case "wireless.ap", "wireless.ap.live":
				found++
				props, _ := item.InputSchema["properties"].(map[string]any)
				state, _ := props["state"].(map[string]any)
				values, _ := state["enum"].([]string)
				if !slices.Equal(values, []string{"idle", "run"}) || props["abnormal"] == nil {
					t.Fatalf("%s missing AP selectors", item.ID)
				}
			case "wireless.client", "wireless.health":
				props, _ := item.InputSchema["properties"].(map[string]any)
				if props["symptom"] != nil || props["focus"] != nil || props["severity"] != nil {
					t.Fatalf("%s exposes text-only filters", item.ID)
				}
			}
		}
		if found != 2 {
			t.Fatalf("found %d AP routes", found)
		}
	}
}
