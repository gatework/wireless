//go:build scripted

package cli_test

import (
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
			r := decode[workflow.Collected](t, lab.run(cli.ExitOK, [][]step{session(reply)}, "collect", "--dimension", "clients", "--output", root, "--quiet")).Result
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
		args := append([]string{"collect", "--dimension", string(wireless.DimensionClients), "--quiet", "--output", root}, flags...)
		got := decode[result](t, l.run(code, scripts, args...)).Result
		if filepath.Dir(got.Path) != root || len(got.Receipts) != 1 {
			t.Fatalf("export root %q, path %q, receipts %d", root, got.Path, len(got.Receipts))
		}
		b, err := os.ReadFile(filepath.Join(got.Path, "collection.json"))
		if err != nil {
			t.Fatal(err)
		}
		var saved workflow.Collected
		if err := json.Unmarshal(b, &saved); err != nil || len(saved.Receipts) != 1 || saved.Receipts[0].Source != got.Receipts[0].Source || saved.Receipts[0].Failure != got.Receipts[0].Failure {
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
		args := append([]string{"collect", "--dimension", string(wireless.DimensionClients), "--quiet"}, flags...)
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
		"collect", "--quiet", "--dimension", string(wireless.DimensionClients), "--max-age", "1ns")).Result
	if len(failed.Receipts) != 1 || failed.Receipts[0].Failure == "" || failed.Summary.Counts[batch.StateFailed] != 1 {
		t.Fatalf("failed refresh: %+v", failed)
	}
	if data := failed.Dimensions[failed.Receipts[0].Device.ID][wireless.DimensionClients]; data.Facts != 0 || data.Status.Complete() {
		t.Fatalf("failed refresh counted historical clients: %+v", data)
	}
	l.run(cli.ExitError, nil, "collect", "--max-age=-1s")
}

func TestLiveRefreshPublishesCurrentEvidence(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	first := decode[workflow.Collected](t, l.run(cli.ExitOK, [][]step{fullSweep(t)}, "collect")).Result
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

func TestLiveRefreshKeepsAttemptTimeAndCacheDecisions(t *testing.T) {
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
	reused := read(cli.ExitOK, nil)
	if reused.Refreshed || reused.Attempt != nil || !reused.LastAttempt.Equal(first.LastAttempt) ||
		!reused.Oldest.Equal(first.Oldest) || !reused.PublishedAt.After(first.PublishedAt) || reused.Receipt.Source != cache.SourceReused {
		t.Fatalf("reuse changed attempt: %+v", reused)
	}
	status := decode[struct {
		Controllers []struct{ Refresh *cache.Status }
	}](t, l.run(cli.ExitOK, nil, "status", "--offline"))
	if len(status.Result.Controllers) != 1 || status.Result.Controllers[0].Refresh == nil || !status.Result.Controllers[0].Refresh.LastAttempt.Equal(first.LastAttempt) {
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
	l.run(cli.ExitOK, [][]step{session(plain(h3c.CommandClients, "Total number of clients: 0"))}, "collect", "--dimension", "clients")
	partial := decode[wireless.Result](t, l.run(cli.ExitIncomplete, nil, "find", "nobody"))
	if partial.Status != "partial" || !partial.Result.Empty() {
		t.Fatalf("missing dimensions returned %s", partial.Status)
	}
	l.run(cli.ExitOK, [][]step{fullSweep(t)}, "collect")
	complete := decode[wireless.Result](t, l.run(cli.ExitOK, nil, "find", "nobody"))
	if complete.Status != "ok" || !complete.Result.Empty() || complete.Result.Clients == nil {
		t.Fatal("empty match lost type or status")
	}
}
