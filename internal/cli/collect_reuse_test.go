//go:build scripted

package cli_test

import (
	"testing"

	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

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
