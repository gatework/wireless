package bootstrap_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/wireless/internal/workflow"

	"github.com/gatework/wireless/internal/bootstrap"
)

func TestExportRequiresMatchingObservation(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.5"), Platform: "h3c_wireless", Labels: map[string]string{"view": "ac"}}
	for _, tc := range []string{"digest", "time", "identity", "future", "stale live", "fallback", "collection id", "session", "mismatch", "drifted"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			batch, err := bootstrap.NewCollectionExport(t.TempDir(), "lab", func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			o := capture.Output{Command: "display selected table", Raw: "selected", RecordedAt: now}
			cr := cache.CommandReceipt{Command: o.Command, Digest: o.Digest(), ObservedAt: now, Source: cache.SourceCollected}
			key := cache.DeviceKey(d, "ac")
			switch tc {
			case "digest":
				cr.Digest = evidence.DigestString("superseded")
			case "time":
				cr.ObservedAt = now.Add(-time.Minute)
			case "identity":
				key = cache.DeviceKey(d, "different-view")
			case "future":
				o.RecordedAt = now.Add(time.Minute)
				cr.ObservedAt = o.RecordedAt
			case "stale live":
				o.RecordedAt = now.Add(-time.Minute)
				cr.ObservedAt = o.RecordedAt
			case "collection id":
				cr.CollectionID = "other"
			case "session":
				cr.Identity = cache.IdentityMatched
			case "mismatch":
				cr.Identity, o.Identity = cache.IdentityMismatch, cache.IdentityMismatch
			case "fallback":
				cr.Source = cache.SourceFallback
			}
			c := capture.Capture{DeviceKey: key, Host: d.Mgmt, Outputs: []capture.Output{o}}
			r := cache.Receipt{Device: d, Dimensions: []cache.DimensionReceipt{{Dimension: "table", Commands: []cache.CommandReceipt{cr}}}}
			if tc == "drifted" {
				r.Failure = failure.CodeDrifted
			}
			if err := batch.Write(t.Context(), c, r); err == nil {
				t.Fatal("export accepted mismatched evidence")
			}
		})
	}
}

func TestCollectionExportBoundToEnvironment(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	ctx := t.Context()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.7"), Platform: "h3c_wireless"}
	batch, err := bootstrap.NewCollectionExport(t.TempDir(), "lab", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	o := capture.Output{Command: "display table", Raw: "selected", RecordedAt: now, Identity: cache.IdentityMatched, CollectionID: "live"}
	cr := cache.CommandReceipt{Command: o.Command, ObservedAt: now, Digest: o.Digest(), Identity: o.Identity, CollectionID: o.CollectionID, Source: cache.SourceCollected}
	r := cache.Receipt{Device: d, Dimensions: []cache.DimensionReceipt{cache.SummarizeCommands("table", []cache.CommandReceipt{cr})}}
	if err := batch.Write(ctx, capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{o}}, r); err != nil {
		t.Fatal(err)
	}
	dir, err := batch.Finish(ctx, workflow.Collected{Receipts: []cache.Receipt{r}})
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := device.New([]device.Device{d})
	if _, _, err := snapshot.ImportSet(ctx, t.TempDir(), "other", inv, dir, true); err == nil {
		t.Fatal("cross-environment import")
	}
	res, _, err := snapshot.ImportSet(ctx, t.TempDir(), "lab", inv, dir, true)
	if err != nil || res.Updated != 1 {
		t.Fatalf("export: %+v %v", res, err)
	}
}
