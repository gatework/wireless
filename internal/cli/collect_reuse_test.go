//go:build scripted

package cli_test

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless"
	wireboot "github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestLive_concurrentCollectionExports(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	root := t.TempDir()
	paths := make([]string, 2)
	// Cleanup runs after both parallel exports have finished.
	t.Cleanup(func() {
		if paths[0] == paths[1] {
			t.Error("concurrent collection runs share a directory")
		}
	})
	for i := range paths {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			lab := *l
			lab.t = t
			reply := plain(h3c.CommandClients, "Total number of clients: 0")
			if i == 1 {
				reply = oneStation(h3c.CommandClients)
			}
			r := decode[workflow.Collected](t, lab.run(cli.ExitOK, [][]step{session(reply)}, "collect", "--all", "--dimension", "clients", "--output", root, "--quiet")).Result
			if len(r.Receipts) != 1 || r.Dimensions["ac1"][wireless.DimensionClients].Facts != i {
				t.Fatalf("run %d used another observation", i)
			}
			paths[i] = r.Path
			receipt := r.Receipts[0]
			c, err := snapshot.ReadDir(t.Context(), filepath.Join(r.Path, receipt.Device.Mgmt.String()))
			if err != nil {
				t.Fatal(err)
			}
			o, ok := c.Answer(h3c.CommandClients)
			if !ok || o.Digest() != receipt.Dimensions[0].Commands[0].Digest {
				t.Fatal("concurrent capture is inconsistent with its own receipt")
			}
		})
	}
}

func TestLive_collectExportContainsChosenEvidence(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	root := t.TempDir()
	type result = workflow.Collected
	read := func(code int, scripts [][]step, flags ...string) result {
		t.Helper()
		args := append([]string{"collect", "--all", "--dimension", string(wireless.DimensionClients), "--quiet", "--output", root}, flags...)
		got := decode[result](t, l.run(code, scripts, args...)).Result
		if filepath.Dir(got.Path) != root || len(got.Receipts) != 1 {
			t.Fatalf("export root %q, path %q, receipts %d", root, got.Path, len(got.Receipts))
		}
		b, err := os.ReadFile(filepath.Join(got.Path, "collection.json"))
		if err != nil {
			t.Fatal(err)
		}
		var saved workflow.Collected
		if err := json.Unmarshal(b, &saved); err != nil || len(saved.Receipts) != 1 || got.CollectionID == "" || saved.CollectionID != got.CollectionID || !saved.Receipts[0].BatchStored || got.Publication != "published" || got.ExportStatus != "exported" || saved.Receipts[0].Source != got.Receipts[0].Source || saved.Receipts[0].Failure != got.Receipts[0].Failure {
			t.Fatalf("manifest differs from command result: %v", err)
		}
		return got
	}
	first := read(cli.ExitOK, [][]step{session(answer(t, h3c.CommandClients, "clients.txt"))})
	second := read(cli.ExitOK, nil, "--max-age", "10m", "--env-file", filepath.Join(l.home, "missing.env"))
	if first.Path == second.Path || second.Receipts[0].Source != cache.SourceReused {
		t.Fatalf("reuse overwrote the original run or changed the source")
	}
	for _, got := range []result{first, second} {
		r := got.Receipts[0]
		c, err := snapshot.ReadDir(t.Context(), filepath.Join(got.Path, r.Device.Mgmt.String()))
		if err != nil {
			t.Fatal(err)
		}
		o, ok := c.Answer(h3c.CommandClients)
		proof := r.Dimensions[0].Commands[0]
		if len(c.Outputs) != 1 || !ok || c.DeviceKey != r.DeviceKey() || o.Digest() != proof.Digest || !o.RecordedAt.Equal(proof.ObservedAt) {
			t.Fatal("exported bytes, device key or observation time differ from the selected receipt")
		}
	}
	broken := append(login(), connectortest.Hangup(h3c.CommandClients+"\n"))
	failed := read(cli.ExitIncomplete, [][]step{broken})
	entries, err := snapshot.ReadAll(t.Context(), failed.Path)
	if err != nil || failed.Receipts[0].Failure == "" {
		t.Fatalf("missing failed run: %v", err)
	}
	for _, c := range entries {
		if _, ok := c.Answer(h3c.CommandClients); ok {
			t.Fatal("failed run exported a previous answer")
		}
	}
}

func TestLive_collectMaxAgeCLI(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	clients := session(answer(t, h3c.CommandClients, "clients.txt"))
	collect := func(scripts [][]step, flags ...string) cache.Receipt {
		t.Helper()
		args := append([]string{"collect", "--all", "--dimension", string(wireless.DimensionClients), "--quiet"}, flags...)
		result := decode[workflow.Collected](t, l.run(cli.ExitOK, scripts, args...)).Result
		if len(result.Receipts) != 1 || result.Dimensions[result.Receipts[0].Device.ID][wireless.DimensionClients].Facts != 2 {
			t.Fatalf("collection: %+v", result)
		}
		return result.Receipts[0]
	}
	first := collect([][]step{clients})
	reused := collect(nil, "--max-age", "10m")
	saved := first.Dimensions[0].Commands[0]
	read := reused.Dimensions[0].Commands[0]
	if reused.Source != cache.SourceReused || read.Source != cache.SourceReused || read.Digest != saved.Digest || !read.ObservedAt.Equal(saved.ObservedAt) {
		t.Fatalf("reuse changed observation: %+v -> %+v", saved, read)
	}
	if next := collect([][]step{clients}); next.Source != cache.SourceCollected {
		t.Fatal(next.Source)
	}
	broken := append(login(), connectortest.Hangup(h3c.CommandClients+"\n"))
	failed := decode[workflow.Collected](t, l.run(cli.ExitIncomplete, [][]step{broken},
		"collect", "--all", "--quiet", "--dimension", string(wireless.DimensionClients), "--max-age", "1ns")).Result
	if len(failed.Receipts) != 1 || failed.Receipts[0].Failure == "" || failed.Summary.Counts[batch.StateFailed] != 1 {
		t.Fatalf("failed refresh: %+v", failed)
	}
	if data := failed.Dimensions[failed.Receipts[0].Device.ID][wireless.DimensionClients]; data.Facts != 0 || data.Status.Complete() {
		t.Fatalf("failed refresh counted historical clients: %+v", data)
	}
	l.run(cli.ExitError, nil, "collect", "--all", "--max-age=-1s")
}

func TestLiveRefreshPublishesCurrentEvidence(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	first := decode[workflow.Collected](t, l.run(cli.ExitOK, [][]step{fullSweep(t)}, "collect", "--all")).Result
	if len(first.Receipts) != 1 {
		t.Fatal("missing original receipt")
	}
	sweep := fullSweep(t)
	sweep[len(login())] = plain(h3c.CommandClients, "Total number of clients: 0")
	l.run(cli.ExitOK, [][]step{sweep}, "cache", "refresh", "--all")
	doc := decode[wireless.Result](t, l.run(cli.ExitOK, nil, "find", stationMAC))
	if len(doc.Result.Clients) != 0 {
		t.Fatal("refresh was shadowed by a previous collection")
	}
	status := decode[struct {
		Controllers []struct{ Refresh *cache.Status }
	}](t, l.run(cli.ExitOK, nil, "status", "--offline")).Result
	if len(status.Controllers) != 1 || status.Controllers[0].Refresh == nil || status.Controllers[0].Refresh.LastAttempt.IsZero() {
		t.Fatalf("no attempt time: %+v", status)
	}
	path, err := environment.Path((bootstrap.Env{Home: l.home}).DataRoot(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	prior, err := environment.LoadMember(t.Context(), path, first.CollectionID, first.Receipts[0].DeviceKey())
	if err != nil || len(h3c.New(h3c.Options{}).Decode(prior.Capture).Clients.Facts) != 2 {
		t.Fatalf("original collection mutated: %v", err)
	}
}

func TestLiveRefreshForcesSelectedEvidence(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	read := func(code int, scripts [][]step, flags ...string) workflow.ControllerFreshness {
		t.Helper()
		args := append([]string{"cache", "refresh"}, flags...)
		f := decode[struct{ Devices int }](t, l.run(code, scripts, args...)).Freshness
		if len(f.Controllers) != 1 {
			t.Fatalf("unexpected refresh: %+v", f)
		}
		return f.Controllers[0]
	}
	first := read(cli.ExitOK, [][]step{fullSweep(t)}, "--all")
	if !first.Refreshed || first.Attempt == nil || first.LastAttempt.IsZero() || first.Oldest.IsZero() {
		t.Fatalf("missing live attempt: %+v", first)
	}
	next := read(cli.ExitOK, [][]step{session(answer(t, h3c.CommandClients, "clients.txt"))}, "--select", "id=ac1", "--dimension", "clients")
	if !next.Refreshed || next.Attempt == nil || !next.PublishedAt.After(first.PublishedAt) || len(next.Receipt.Dimensions) != 1 {
		t.Fatalf("scoped refresh: %+v", next)
	}
	status := decode[struct {
		Controllers []struct{ Refresh *cache.Status }
	}](t, l.run(cli.ExitOK, nil, "status", "--offline"))
	if len(status.Result.Controllers) != 1 || status.Result.Controllers[0].Refresh == nil || !status.Result.Controllers[0].Refresh.LastAttempt.Equal(next.LastAttempt) {
		t.Fatalf("status moved attempt: %+v", status)
	}
}

func TestLiveQueryCoverage(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	noEvidence := decode[map[string]any](t, l.run(cli.ExitIncomplete, nil, "find", "nobody"))
	if noEvidence.Status != "failed" {
		t.Fatalf("missing controller returned %s", noEvidence.Status)
	}
	l.run(cli.ExitOK, [][]step{session(plain(h3c.CommandClients, "Total number of clients: 0"))}, "collect", "--all", "--dimension", "clients")
	partial := decode[wireless.Result](t, l.run(cli.ExitIncomplete, nil, "find", "nobody"))
	if partial.Status != "partial" || !partial.Result.Empty() {
		t.Fatalf("missing dimensions returned %s", partial.Status)
	}
	l.run(cli.ExitOK, [][]step{fullSweep(t)}, "collect", "--all")
	complete := decode[wireless.Result](t, l.run(cli.ExitOK, nil, "find", "nobody"))
	if complete.Status != "ok" || !complete.Result.Empty() || complete.Result.Clients == nil {
		t.Fatal("empty match lost type or status")
	}
}

func TestProjectionFailureKeepsPublishedCollection(t *testing.T) {
	t.Parallel()
	l := newLab(t, false)
	cfg, err := wireboot.Load(t.Context(), wireboot.Options{Home: l.home, ConfigPath: l.settings, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.CacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	// Only the journal is broken. The verified environment remains writable.
	if err := os.WriteFile(filepath.Join(cfg.CacheDir, "journal"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	r := decode[workflow.Collected](t, l.run(cli.ExitIncomplete, [][]step{session(answer(t, h3c.CommandClients, "clients.txt"))}, "collect", "--all", "--dimension", "clients")).Result
	if r.CollectionID == "" || r.Publication != "published" || r.SightingsStatus != "failed" || len(r.Receipts) != 1 || !r.Receipts[0].BatchStored {
		t.Fatalf("lost publication: %+v", r)
	}
	layout := bootstrap.Env{App: "wireless", Home: l.home}
	name := layout.EnvironmentName(nil)
	path, err := environment.Path(layout.DatabaseTarget(name), name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := environment.LoadMember(t.Context(), path, r.CollectionID, r.Receipts[0].DeviceKey()); err != nil {
		t.Fatal(err)
	}
}

func TestReviewProtectsCommittedEvidence(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	r := decode[workflow.Collected](t, l.run(cli.ExitOK, [][]step{fullSweep(t)}, "collect", "--all")).Result
	var doc actionDocument
	if err := json.Unmarshal(l.run(cli.ExitOK, nil, "change", "--plan", "--action", "block", stationMAC, "--offline"), &doc); err != nil {
		t.Fatal(err)
	}
	s := doc.Result.Selection
	if len(s.Collections) != 1 || s.Collections[0] != r.CollectionID || len(s.RefreshDimensions) != 2 {
		t.Fatalf("missing review evidence: %+v", s)
	}
	path, err := environment.Path((bootstrap.Env{Home: l.home}).DataRoot(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	err = environment.Read(t.Context(), path, func(db *sql.DB) error {
		var owner string
		if err := db.QueryRowContext(t.Context(), "SELECT owner FROM private_collection_holds WHERE kind='wireless_plan' AND collection_id=?", r.CollectionID).Scan(&owner); err != nil {
			return err
		}
		if owner != doc.Result.ID {
			t.Fatalf("wrong hold owner %q", owner)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLive_configurationRetry(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	broken := append(login(), connectortest.Hangup(h3c.CommandConfiguration+"\n"))
	recovered := session(answer(t, h3c.CommandConfiguration, "config.txt"))
	args := []string{"collect", "--all", "--dimension", "configuration", "--parallel", "50", "--quiet", "--output", t.TempDir()}
	got := decode[workflow.Collected](t, l.run(cli.ExitOK, [][]step{broken, recovered}, args...)).Result
	if got.Retry == nil || got.EffectiveSummary == nil || got.Summary.Counts[batch.StateFailed] != 1 || got.EffectiveSummary.Counts[batch.StateSucceeded] != 1 || got.CollectionID == got.Retry.CollectionID || got.Path == got.Retry.Path || got.Retry.ConfigurationIndex != "published" {
		t.Fatalf("first=%v retry=%v effective=%v", got.Summary.Counts, got.Retry, got.EffectiveSummary)
	}
}

func TestLive_configurationRetryBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		extra []string
		retry bool
	}{
		{name: "twice closed", retry: true},
		{name: "age limited", extra: []string{"--max-age", "1m"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, true)
			broken := func() []step { return append(login(), connectortest.Hangup(h3c.CommandConfiguration+"\n")) }
			scripts := [][]step{broken()}
			if tc.retry {
				scripts = append(scripts, broken())
			}
			args := append([]string{"collect", "--all", "--dimension", "configuration", "--quiet"}, tc.extra...)
			got := decode[workflow.Collected](t, l.run(cli.ExitIncomplete, scripts, args...)).Result
			if (got.Retry != nil) != tc.retry || got.Summary.Counts[batch.StateFailed] != 1 {
				t.Fatal("wrong retry scope")
			}
			if tc.retry && (got.Retry.CollectionID == "" || got.Retry.CollectionID == got.CollectionID || got.EffectiveSummary == nil || got.EffectiveSummary.Counts[batch.StateFailed] != 1) {
				t.Fatal("lost failed retry")
			}
		})
	}
}
