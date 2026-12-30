package workflow_test

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

type countingDecoder struct {
	*h3c.Vendor
	calls, mixed atomic.Int64
}

func (v *countingDecoder) DecodeContext(ctx context.Context, c capture.Capture) (*wireless.Snapshot, error) {
	v.calls.Add(1)
	_, clients := c.Output(h3c.CommandClients)
	_, sessions := c.Output(h3c.CommandMAC)
	if clients && sessions {
		v.mixed.Add(1)
	}
	return v.Vendor.DecodeContext(ctx, c)
}

func TestCollectLiveDecodesOnce(t *testing.T) {
	t.Parallel()
	// More devices than workers exercise the overlap of capture and export.
	targets := acs(5)
	dial := &dialer{acs: map[netip.Addr]*controller{}}
	for _, d := range targets[:4] {
		dial.acs[d.Mgmt] = newController(t)
	}
	dial.acs[targets[1].Mgmt].answers[h3c.CommandClients] = "Total number of clients: 0"
	dial.acs[targets[2].Mgmt].answers[h3c.CommandClients] = "Total number of clients: 5"
	store, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	v := &countingDecoder{Vendor: h3c.New(h3c.Options{})}
	exported := make(map[string]cache.Receipt)
	got, err := workflow.Collect(t.Context(), workflow.CollectRequest{
		Targets: targets, Dimensions: []evidence.Dimension{wireless.DimensionClients},
		Vendor: v, Store: store, Dialer: dial, Workers: 2, Now: func() time.Time { return t0 },
		Export: func(_ context.Context, _ capture.Capture, r cache.Receipt) error {
			exported[r.Device.ID] = r
			return nil
		},
	})
	if err == nil || got.Summary.Counts[batch.StateFailed] != 2 || len(exported) != len(targets) {
		t.Fatalf("summary=%+v exported=%d err=%v", got.Summary, len(exported), err)
	}
	if v.calls.Load() != 4 {
		t.Errorf("decoded %d times for four captures", v.calls.Load())
	}
	if _, ok := got.Dimensions[targets[4].ID]; ok || exported[targets[4].ID].Failure != failure.CodeUnreachable {
		t.Fatal("unreachable controller produced a table or lost its receipt")
	}
	wantFacts := []int{2, 0, 0, 2}
	for i, d := range targets[:4] {
		stats := got.Dimensions[d.ID][wireless.DimensionClients]
		dims := exported[d.ID].Dimensions
		want := evidence.StatusComplete
		if i == 2 {
			want = evidence.StatusPartial
		}
		if stats.Status != want || stats.Facts != wantFacts[i] || len(dims) != 1 || dims[0].Status != want {
			t.Errorf("controller %s: summary=%+v receipt=%+v", d.ID, stats, exported[d.ID])
		}
	}
}

func TestCollectLiveCancelledAfterDecode(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	targets := acs(1)
	store, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	exported := false
	got, err := workflow.Collect(ctx, workflow.CollectRequest{
		Targets: targets, Dimensions: []evidence.Dimension{wireless.DimensionClients},
		Vendor: &cancelDecoder{Vendor: h3c.New(h3c.Options{}), cancel: cancel},
		Store:  store, Dialer: &dialer{acs: map[netip.Addr]*controller{targets[0].Mgmt: newController(t)}},
		Export: func(context.Context, capture.Capture, cache.Receipt) error {
			exported = true
			return nil
		},
	})
	if !errors.Is(err, context.Canceled) || !got.Summary.Interrupted || exported {
		t.Fatalf("cancelled collection: summary=%+v exported=%v err=%v", got.Summary, exported, err)
	}
}

func TestCollectBoundedReuse(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		age             time.Duration
		refresh, failed bool
	}{
		{name: "exact age", age: time.Minute},
		{name: "attested untagged", age: time.Second},
		{name: "no identity", refresh: true},
		{name: "untagged drift", refresh: true},
		{name: "tagged mismatch", refresh: true},
		{name: "other view", refresh: true},
		{name: "other receipt", refresh: true},
		{name: "different receipt bytes", refresh: true},
		{name: "different receipt time", refresh: true},
		{name: "decoded count mismatch", refresh: true},
		{name: "separator without client table", refresh: true},
		{name: "future observation", age: -time.Second, refresh: true},
		{name: "stale", age: time.Minute + time.Nanosecond, refresh: true},
		{name: "failed stale refresh", age: time.Hour, refresh: true, failed: true},
		{name: "unreachable", age: time.Hour, refresh: true, failed: true},
		{name: "no credentials", age: time.Hour, failed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			targets := acs(1)
			d := targets[0]
			v := h3c.New(h3c.Options{})
			ac := newController(t)
			dial := &dialer{acs: map[netip.Addr]*controller{d.Mgmt: ac}}
			st, err := snapshot.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			dims := []evidence.Dimension{wireless.DimensionClients}
			c := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, ""), Outputs: []capture.Output{{Command: h3c.CommandClients, Raw: ac.answers[h3c.CommandClients], RecordedAt: t0.Add(-tc.age)}}}
			switch tc.name {
			case "attested untagged", "untagged drift", "no identity", "other receipt", "different receipt bytes", "different receipt time":
				c.DeviceKey = ""
			case "tagged mismatch":
				c.Outputs[0].Identity = cache.IdentityMismatch
			case "other view":
				c.DeviceKey = cache.DeviceKey(d, "other")
			case "decoded count mismatch":
				c.Outputs[0].Raw = strings.Replace(c.Outputs[0].Raw, "Total number of clients: 2", "Total number of clients: 100", 1)
			case "separator without client table":
				c.Outputs[0].Raw = "-----"
			}
			proof := ops.Receipt(d, v, dims, c, cache.SourceCollected, nil)
			proof.Stored = true
			switch tc.name {
			case "untagged drift":
				proof.Failure = failure.CodeDrifted
			case "other receipt":
				proof.Device.ID = "another-controller"
			case "different receipt bytes":
				proof.Dimensions[0].Commands[0].Digest = evidence.DigestString("other answer")
			case "different receipt time":
				proof.Dimensions[0].Commands[0].ObservedAt = t0.Add(-time.Hour)
			}
			if tc.name != "no identity" {
				if err := st.SetStatus(t.Context(), d.Mgmt, cache.Status{Receipt: &proof}); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.Save(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			rec := &recorder{}
			req := workflow.CollectRequest{Targets: targets, Dimensions: dims, Vendor: v, Dialer: dial, Store: st, Sightings: rec, MaxAge: time.Minute, Now: func() time.Time { return t0 }}
			expectedCode := failure.CodeUnset
			switch tc.name {
			case "failed stale refresh":
				delete(ac.answers, h3c.CommandClients)
				expectedCode = failure.CodeRejected
			case "unreachable":
				ac.unreachable = true
				expectedCode = failure.CodeUnreachable
			case "no credentials":
				req.Dialer = nil
				expectedCode = failure.CodeNoCreds
			}
			got, err := workflow.Collect(t.Context(), req)
			if err != nil || len(got.Receipts) != 1 || got.Summary.Requested != 1 || len(got.Summary.Devices) != 1 || (dial.opens == 1) != tc.refresh {
				t.Fatalf("opens=%d summary=%+v error=%v", dial.opens, got.Summary, err)
			}
			receipt := got.Receipts[0]
			data := got.Dimensions[d.ID][wireless.DimensionClients]
			if receipt.Failure != expectedCode {
				t.Fatalf("receipt=%+v", receipt)
			}
			if tc.failed {
				if got.Summary.Counts[batch.StateFailed] != 1 || data.Status.Complete() || data.Facts != 0 || receipt.Source == cache.SourceFallback || len(rec.obs) != 0 {
					t.Fatalf("historical data credited to failure: %+v", got)
				}
				return
			}
			wantSource := cache.SourceReused
			if tc.refresh {
				wantSource = cache.SourceCollected
			}
			if receipt.Source != wantSource || data.Status != evidence.StatusComplete || data.Facts != 2 || got.Summary.Counts[batch.StateSucceeded] != 1 || (len(rec.obs) > 0) != tc.refresh {
				t.Fatalf("source=%s sightings=%d result=%+v", wantSource, len(rec.obs), got)
			}
		})
	}
}

func TestCollectReusesOneDimensionWhileRefreshingAnother(t *testing.T) {
	t.Parallel()
	targets := acs(1)
	d := targets[0]
	ac := newController(t)
	dial := &dialer{acs: map[netip.Addr]*controller{d.Mgmt: ac}}
	st, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key := cache.DeviceKey(d, "")
	original := capture.Output{Command: h3c.CommandClients, Raw: ac.answers[h3c.CommandClients], RecordedAt: t0.Add(-time.Second)}
	if err := st.Save(t.Context(), capture.Capture{Host: d.Mgmt, DeviceKey: key, Outputs: []capture.Output{original}}); err != nil {
		t.Fatal(err)
	}
	// Only the missing dimension has a live answer. Re-reading clients would fail.
	delete(ac.answers, h3c.CommandClients)
	ac.answers[h3c.CommandMAC] = h3c.CommandMAC + "\nTotal connections: 0\n<AC-1>"
	rec := &recorder{}
	v := &countingDecoder{Vendor: h3c.New(h3c.Options{})}
	req := workflow.CollectRequest{
		Targets: targets, Dimensions: []evidence.Dimension{wireless.DimensionClients, wireless.DimensionMAC},
		Vendor: v, Dialer: dial, Store: st, Sightings: rec, MaxAge: time.Minute, Now: func() time.Time { return t0 },
	}
	got, err := workflow.Collect(t.Context(), req)
	if err != nil || got.Summary.Counts[batch.StateSucceeded] != 1 || len(got.Receipts) != 1 {
		t.Fatalf("mixed refresh: %+v %v", got, err)
	}
	dims := got.Receipts[0].Dimensions
	if dims[0].Source != cache.SourceReused || dims[1].Source != cache.SourceCollected || len(rec.obs) != 0 {
		t.Fatalf("mixed provenance: %+v, sightings %d", dims, len(rec.obs))
	}
	if v.mixed.Load() != 1 || got.Dimensions[d.ID][wireless.DimensionClients].Facts != 2 {
		t.Fatalf("mixed capture decoded %d times, summary %+v", v.mixed.Load(), got.Dimensions[d.ID])
	}
	got, err = workflow.Collect(t.Context(), req)
	if err != nil || dial.opens != 1 || got.Summary.Counts[batch.StateSucceeded] != 1 || got.Receipts[0].Source != cache.SourceReused {
		t.Fatalf("second request: %+v, opens %d, %v", got, dial.opens, err)
	}
	stored, ok, err := st.Load(t.Context(), d.Mgmt)
	client, found := stored.Answer(h3c.CommandClients)
	if err != nil || !ok || !found || stored.DeviceKey != key || client.Digest() != original.Digest() || !client.RecordedAt.Equal(original.RecordedAt) {
		t.Fatalf("stored client identity, bytes or observation time changed: found %t, %v", found, err)
	}
}

func TestCancelledBoundedCollection(t *testing.T) {
	t.Parallel()
	st, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dial := &dialer{}
	got, err := workflow.Collect(ctx, workflow.CollectRequest{Targets: acs(2), Dimensions: []evidence.Dimension{wireless.DimensionClients}, Vendor: h3c.New(h3c.Options{}), Store: st, Dialer: dial, MaxAge: time.Minute})
	if !errors.Is(err, context.Canceled) || !got.Summary.Interrupted || got.Summary.Counts[batch.StateSkipped] != 2 || len(got.Receipts) != 2 || dial.opens != 0 {
		t.Fatalf("cancelled collection: %+v, opens %d, error %v", got, dial.opens, err)
	}
}

func TestRefreshRejectsMismatchedSessionOnly(t *testing.T) {
	t.Parallel()
	for _, mode := range []cache.Mode{cache.ModeOffline, cache.ModeAuto} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			st, err := snapshot.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			targets := acs(2)
			for i, d := range targets {
				o := capture.Output{Command: h3c.CommandClients, RecordedAt: t0, Raw: "Total number of clients: 0", Identity: cache.IdentityMatched, CollectionID: "first"}
				if i == 0 {
					o.Identity = cache.IdentityMismatch
				}
				c := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, ""), Outputs: []capture.Output{o}}
				if err := st.Save(t.Context(), c); err != nil {
					t.Fatal(err)
				}
			}
			policy := workflow.DefaultPolicy()
			policy.Mode = mode
			got, f, err := workflow.Refresh(t.Context(), workflow.RefreshRequest{
				Targets: targets, Dimensions: []evidence.Dimension{wireless.DimensionClients}, Vendor: h3c.New(h3c.Options{}),
				Cache: st, Policy: policy, Now: func() time.Time { return t0.Add(time.Second) },
			})
			if err != nil || len(got) != 1 || got[0].Host != targets[1].Mgmt || len(f.Controllers) != 2 ||
				f.Controllers[0].Failure != failure.CodeDrifted || f.Controllers[1].Failure != "" {
				t.Fatalf("captures=%d controllers=%d err=%v", len(got), len(f.Controllers), err)
			}
		})
	}
}

func TestConflictedControllerHasNoSuccessOrSightings(t *testing.T) {
	t.Parallel()
	targets := acs(1)
	d := targets[0]
	ac := newController(t)
	dial := conflictingStationPort{&dialer{acs: map[netip.Addr]*controller{d.Mgmt: ac}}}
	st, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	var exported bool
	got, err := workflow.Collect(t.Context(), workflow.CollectRequest{
		Targets: targets, Dimensions: []evidence.Dimension{wireless.DimensionClients},
		Vendor: h3c.New(h3c.Options{}), Dialer: dial, Store: st, Sightings: rec,
		Now: func() time.Time { return t0 },
		Export: func(_ context.Context, c capture.Capture, rc cache.Receipt) error {
			exported = true
			if !c.Empty() || rc.Failure != failure.CodeDrifted {
				t.Errorf("published untrusted controller: %+v", rc)
			}
			return nil
		},
	})
	if !exported || len(got.Receipts) != 1 || got.Receipts[0].Failure != failure.CodeDrifted ||
		got.Summary.Counts[batch.StateFailed] != 1 || len(rec.obs) != 0 || len(got.Dimensions) != 0 {
		t.Fatalf("unexpected result: %+v err=%v", got, err)
	}
	status, ok, err := st.Status(t.Context(), d.Mgmt)
	if err != nil || !ok || !status.LastSuccess.IsZero() || !status.LastAttempt.Equal(t0) {
		t.Fatalf("status: %+v %v", status, err)
	}
}

func TestControllerConflictPreservesVerifiedSnapshot(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	targets := acs(1)
	d := targets[0]
	ac := newController(t)
	store, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	verified := capture.Output{
		Command: h3c.CommandClients, Raw: ac.answers[h3c.CommandClients], RecordedAt: t0.Add(-time.Minute),
		Identity: cache.IdentityMatched, CollectionID: "verified",
	}
	if err := store.Save(ctx, capture.Capture{
		Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, ""), Outputs: []capture.Output{verified},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := workflow.Collect(ctx, workflow.CollectRequest{
		Targets: targets, Dimensions: []evidence.Dimension{wireless.DimensionClients},
		Vendor: h3c.New(h3c.Options{}), Store: store, Now: func() time.Time { return t0 },
		Dialer: conflictingStationPort{&dialer{acs: map[netip.Addr]*controller{d.Mgmt: ac}}},
		Export: func(context.Context, capture.Capture, cache.Receipt) error { return nil },
	})
	if len(got.Receipts) != 1 || got.Receipts[0].Failure != failure.CodeDrifted {
		t.Fatalf("expected drifted attempt, err=%v", err)
	}
	after, ok, err := store.Load(ctx, d.Mgmt)
	if err != nil || !ok {
		t.Fatalf("verified snapshot missing, err=%v", err)
	}
	if row, ok := after.Output(verified.Command); !ok || !row.SameObservation(verified) {
		t.Fatal("conflicting attempt changed the verified snapshot")
	}
}

func TestRefreshRepairsIncompleteTableWithinTTL(t *testing.T) {
	t.Parallel()
	targets := acs(1)
	d := targets[0]
	ac := newController(t)
	dial := &dialer{acs: map[netip.Addr]*controller{d.Mgmt: ac}}
	store, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	v := h3c.New(h3c.Options{})
	before := t0.Add(-time.Second)
	truncated := strings.Replace(ac.answers[h3c.CommandClients], "Total number of clients: 2", "Total number of clients: 100", 1)
	c := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, ""), Outputs: []capture.Output{
		{Command: h3c.CommandClients, Raw: truncated, RecordedAt: before},
		{Command: h3c.CommandMAC, Raw: h3c.CommandMAC + "\nTotal connections: 0\n<AC-1>", RecordedAt: before},
	}}
	if err := store.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	delete(ac.answers, h3c.CommandMAC)
	req := workflow.RefreshRequest{Targets: targets, Dimensions: []evidence.Dimension{wireless.DimensionClients, wireless.DimensionMAC}, Vendor: v, Dialer: dial, Cache: store, Policy: workflow.DefaultPolicy(), Now: func() time.Time { return t0 }}
	caps, f, err := workflow.Refresh(t.Context(), req)
	if err != nil || len(caps) != 1 || dial.opens != 1 || len(f.Controllers) != 1 || f.Controllers[0].Receipt == nil {
		t.Fatalf("refresh: captures=%d opens=%d err=%v", len(caps), dial.opens, err)
	}
	snap := v.Decode(caps[0])
	dims := f.Controllers[0].Receipt.Dimensions
	if !snap.Clients.Status.Complete() || !snap.MAC.Status.Complete() || !snap.MAC.ObservedAt.Equal(before) ||
		len(dims) != 2 || dims[0].Source != cache.SourceCollected || dims[1].Source != cache.SourceReused {
		t.Fatalf("clients=%s MAC=%s dimensions=%+v", snap.Clients.Status, snap.MAC.Status, dims)
	}
}

func TestRefreshBacksOffAfterIncompleteDecode(t *testing.T) {
	t.Parallel()
	targets := acs(1)
	d := targets[0]
	ac := newController(t)
	ac.answers[h3c.CommandClients] = strings.Replace(ac.answers[h3c.CommandClients], "Total number of clients: 2", "Total number of clients: 100", 1)
	dial := &dialer{acs: map[netip.Addr]*controller{d.Mgmt: ac}}
	store, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	v := h3c.New(h3c.Options{})
	now := t0
	req := workflow.RefreshRequest{Targets: targets, Dimensions: []evidence.Dimension{wireless.DimensionClients}, Vendor: v, Dialer: dial, Cache: store, Policy: workflow.DefaultPolicy(), Now: func() time.Time { return now }}
	caps, f, err := workflow.Refresh(t.Context(), req)
	if err != nil || len(caps) != 1 || len(f.Controllers) != 1 || f.Controllers[0].Failure != failure.CodeIncomplete {
		t.Fatalf("expected incomplete attempt: captures=%d freshness=%+v err=%v", len(caps), f.Controllers, err)
	}
	if got := v.Decode(caps[0]).Clients; got.Status != evidence.StatusPartial || len(got.Facts) != 2 {
		t.Fatalf("incomplete response lost valid rows: %s (%d)", got.Status, len(got.Facts))
	}
	now = now.Add(time.Second)
	_, f, err = workflow.Refresh(t.Context(), req)
	if err != nil || dial.opens != 1 || len(f.Controllers) != 1 || f.Controllers[0].Skipped != workflow.SkipBackoff {
		t.Fatalf("expected backoff: opens=%d freshness=%+v err=%v", dial.opens, f.Controllers, err)
	}
	req.Policy.Mode = workflow.ModeOffline
	caps, _, err = workflow.Refresh(t.Context(), req)
	if err != nil || dial.opens != 1 || len(caps) != 1 || v.Decode(caps[0]).Clients.Status != evidence.StatusPartial {
		t.Fatalf("offline replay: captures=%d opens=%d err=%v", len(caps), dial.opens, err)
	}
}
