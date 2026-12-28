package observations_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/vendors/h3c"
)

var epoch = time.Date(2026, 11, 20, 1, 0, 0, 0, time.UTC)

func member(d device.Device, at time.Time, dims ...evidence.Dimension) environment.Member {
	vendor := h3c.New(h3c.Options{})
	c := capture.Capture{Host: d.Mgmt}
	for _, cmd := range vendor.CollectCommands(dims...) {
		c.Outputs = append(c.Outputs, capture.Output{Command: cmd, Raw: "synthetic output", RecordedAt: at})
	}
	return environment.Member{Device: d, Capture: c, Receipt: ops.Receipt(d, vendor, dims, c, cache.SourceCollected, nil)}
}

func publish(t *testing.T, root, id string, at time.Time, members ...environment.Member) string {
	t.Helper()
	run := environment.Collection{ID: id, Module: "wireless", Started: at, Finished: at, Devices: members}
	if err := environment.Publish(t.Context(), root, "test", run); err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(root, "test")
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func current(t *testing.T, path string, d device.Device) observations.Latest {
	t.Helper()
	got, err := observations.Current(t.Context(), path, []device.Device{d}, wireless.Dimensions())
	if err != nil || len(got) != 1 {
		t.Fatalf("members = %d, err = %v", len(got), err)
	}
	if got[0].Capture.DeviceKey != cache.DeviceKey(d, d.Labels["view"]) || got[0].Device.ID != d.ID {
		t.Fatalf("wrong identity %+v", got[0].Device)
	}
	return got[0]
}

func TestCurrentMergesOnlyMatchingIdentities(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	d := device.Device{ID: "ac-a", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	later := epoch.Add(time.Hour)
	publish(t, root, "sweep", epoch, member(d, epoch, wireless.DimensionClients, wireless.DimensionDot1X, wireless.DimensionAccessPoints))
	publish(t, root, "watch", later, member(d, later, wireless.DimensionClients))
	replaced := d
	replaced.ID = "ac-b"
	view := d
	view.Labels = map[string]string{"view": "other"}
	newest := later.Add(time.Hour)
	path := publish(t, root, "other", newest, member(replaced, newest, wireless.DimensionDot1X), member(view, newest, wireless.DimensionAccessPoints))
	got := current(t, path, d)
	if len(got.Receipt.Dimensions) != 3 || len(got.Capture.Outputs) != 3 {
		t.Fatalf("merged evidence = %+v", got.Receipt)
	}
	for cmd, want := range map[string]time.Time{
		h3c.CommandClients: later, h3c.CommandDot1X: epoch, h3c.CommandAccessPoints: epoch,
	} {
		if out, ok := got.Capture.Answer(cmd); !ok || !out.RecordedAt.Equal(want) {
			t.Errorf("%s observed %v, want %v", cmd, out.RecordedAt, want)
		}
	}
	for _, other := range []device.Device{replaced, view} {
		if m := current(t, path, other); len(m.Capture.Outputs) != 1 || !m.Capture.RecordedAt().Equal(newest) {
			t.Errorf("wrong view %+v", m.Device)
		}
	}
}

func TestCurrentDoesNotHideFailedAttempts(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac-a", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	root := t.TempDir()
	publish(t, root, "sweep", epoch, member(d, epoch, wireless.DimensionClients, wireless.DimensionDot1X))
	later := epoch.Add(time.Hour)
	failed := environment.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.Code("timeout"), LastAttempt: later}}
	failed.Receipt.Dimensions = []cache.DimensionReceipt{{Dimension: wireless.DimensionClients, Source: cache.SourceUnavailable, Status: evidence.StatusFailed}}
	path := publish(t, root, "watch", later, failed)
	got := current(t, path, d)
	if !got.LastAttempt.Equal(later) {
		t.Fatalf("last attempt %v, want %v", got.LastAttempt, later)
	}
	if got.Receipt.Failure != failed.Receipt.Failure {
		t.Errorf("failure disappeared: %+v", got.Receipt)
	}
	if _, ok := got.Capture.Answer(h3c.CommandClients); ok {
		t.Error("old successful clients replaced the failed watch")
	}
	if _, ok := got.Capture.Answer(h3c.CommandDot1X); !ok {
		t.Error("unrelated authentication evidence erased")
	}
	// A later authentication-only update must still respect the failed client watch.
	newest := later.Add(time.Hour)
	publish(t, root, "auth", newest, member(d, newest, wireless.DimensionDot1X))
	got = current(t, path, d)
	if _, ok := got.Capture.Answer(h3c.CommandClients); ok {
		t.Error("old successful clients resurfaced after auth refresh")
	}
	status := evidence.StatusNotRequested
	for _, dim := range got.Receipt.Dimensions {
		if dim.Dimension == wireless.DimensionClients {
			status = dim.Status
		}
	}
	if status != evidence.StatusFailed {
		t.Errorf("missing client failure: %+v", got.Receipt)
	}
	failed.Receipt.Dimensions = nil
	publish(t, root, "unavailable", newest.Add(time.Hour), failed)
	got = current(t, path, d)
	if got.Receipt.Failure == "" || len(got.Capture.Outputs) != 0 {
		t.Error("failed unscoped acquisition resurrected prior payloads")
	}
	// A subsequent watch restores its own dimension only. The intervening
	// whole-controller failure still invalidates the older authentication table.
	recovered := newest.Add(2 * time.Hour)
	publish(t, root, "recovered", recovered, member(d, recovered, wireless.DimensionClients))
	got = current(t, path, d)
	if out, ok := got.Capture.Answer(h3c.CommandClients); !ok || !out.RecordedAt.Equal(recovered) {
		t.Fatal("latest client watch missing after recovery")
	}
	if _, ok := got.Capture.Answer(h3c.CommandDot1X); ok || len(got.Receipt.Dimensions) != 1 {
		t.Fatal("authentication from before controller failure resurfaced")
	}
	if got.FailureFor([]evidence.Dimension{wireless.DimensionDot1X}) != failure.CodeTimeout || got.FailureFor([]evidence.Dimension{wireless.DimensionClients}) != "" {
		t.Fatal("partial recovery lost the per-dimension failure boundary")
	}
}

func TestCurrentExplicitlyEmptyScope(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac-a", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	path := publish(t, t.TempDir(), "collect", epoch, member(d, epoch, wireless.DimensionClients))
	standalone, err := observations.Current(t.Context(), path, nil, wireless.Dimensions())
	if err != nil || len(standalone) != 1 {
		t.Fatal("standalone", len(standalone), err)
	}
	none, err := observations.Current(t.Context(), path, []device.Device{}, wireless.Dimensions())
	if err != nil || len(none) != 0 {
		t.Fatal("empty selection", len(none), err)
	}
}

func TestCurrentOrdersSubmillisecondFailures(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	failed := environment.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeTimeout}}
	// RFC3339Nano omits both a zero fractional part and trailing zeroes.
	// An earlier success must not overshadow a failure in the same millisecond.
	for _, before := range []time.Time{epoch, epoch.Add(100 * time.Millisecond)} {
		root := t.TempDir()
		path := publish(t, root, "z-sweep", before, member(d, before, wireless.DimensionClients, wireless.DimensionDot1X))
		publish(t, root, "a-failed", before.Add(time.Microsecond), failed)
		got := current(t, path, d)
		if got.Receipt.Failure != failure.CodeTimeout || len(got.Capture.Outputs) != 0 {
			t.Errorf("%v: earlier success hid a failure, code=%q outputs=%d", before, got.Receipt.Failure, len(got.Capture.Outputs))
		}
	}
}

func TestCurrentSeparatesRepublishedEvidenceFromAttempts(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	currentAt := epoch.Add(time.Hour)
	path := publish(t, root, "fresh", currentAt, member(d, currentAt, wireless.DimensionClients))
	publish(t, root, "late", currentAt.Add(time.Hour), member(d, epoch, wireless.DimensionClients))
	got := current(t, path, d)
	if len(got.States) != 1 || got.States[0].AttemptID != "late" || got.States[0].CollectionID != "fresh" || !got.Capture.RecordedAt().Equal(currentAt) {
		t.Fatalf("late reply replaced newer observation: %+v", got)
	}
	failed := environment.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeTimeout, Dimensions: []cache.DimensionReceipt{{Dimension: wireless.DimensionClients, Source: cache.SourceUnavailable, Status: evidence.StatusFailed}}}}
	publish(t, root, "failed", currentAt.Add(2*time.Hour), failed)
	got = current(t, path, d)
	if len(got.States) != 1 || got.States[0].AttemptID != "failed" || !got.States[0].Fallback || got.States[0].CollectionID != "fresh" || !got.Capture.Empty() {
		t.Fatalf("failed attempt hid the historical reference or reused old rows: %+v", got)
	}
}

func TestCurrentScopesMixedFailure(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac-a", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	m := member(d, epoch, wireless.DimensionDot1X)
	m.Receipt.Failure = failure.CodeIncomplete
	m.Receipt.Dimensions = append(m.Receipt.Dimensions, cache.DimensionReceipt{
		Dimension: wireless.DimensionConfiguration, Status: evidence.StatusFailed, Source: cache.SourceUnavailable,
	})
	path := publish(t, t.TempDir(), "mixed", epoch, m)
	dims := []evidence.Dimension{wireless.DimensionDot1X}
	selected, err := observations.Current(t.Context(), path, []device.Device{d}, dims)
	if err != nil || len(selected) != 1 {
		t.Fatalf("selected=%d err=%v", len(selected), err)
	}
	if selected[0].Receipt.Failure != "" {
		t.Errorf("optional configuration failed the authentication query: %v", selected[0].Receipt.Failure)
	}
	all := current(t, path, d)
	if all.FailureFor(dims) != "" || all.FailureFor([]evidence.Dimension{wireless.DimensionConfiguration}) != failure.CodeIncomplete {
		t.Error("optional replay evidence contaminated the requested outcome")
	}
	if all.Receipt.Failure != failure.CodeIncomplete {
		t.Errorf("all dimensions lost configuration failure: %v", all.Receipt.Failure)
	}
}

func TestCurrentPreservesControllerIntegrityFailure(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	d := device.Device{ID: "ac-a", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	m := member(d, epoch, wireless.DimensionDot1X)
	m.Receipt.Failure = failure.CodeDrifted
	publish(t, root, "drift", epoch, m)
	later := epoch.Add(time.Hour)
	path := publish(t, root, "clients", later, member(d, later, wireless.DimensionClients))
	got := current(t, path, d)
	if got.FailureFor([]evidence.Dimension{wireless.DimensionDot1X}) != failure.CodeDrifted {
		t.Fatal("unrelated refresh cleared an identity failure")
	}
	if _, ok := got.Capture.Answer(h3c.CommandDot1X); ok {
		t.Fatal("current view included an unverified controller's reply")
	}
	if _, ok := got.Capture.Answer(h3c.CommandClients); !ok {
		t.Fatal("independent client observation was lost")
	}
}

func TestCurrentLateAttemptPreservesControllerFailure(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	fresh := epoch.Add(time.Hour)
	path := publish(t, root, "fresh", fresh, member(d, fresh, wireless.DimensionClients))
	late := member(d, epoch, wireless.DimensionClients)
	late.Receipt.Failure = failure.CodeDrifted
	publish(t, root, "late", fresh.Add(time.Hour), late)
	publish(t, root, "auth", fresh.Add(2*time.Hour), member(d, fresh, wireless.DimensionDot1X))
	got := current(t, path, d)
	if !got.Capture.RecordedAt().Equal(fresh) || got.FailureFor([]evidence.Dimension{wireless.DimensionDot1X}) != "" {
		t.Fatal("late publication replaced newer evidence or failed an unrelated query")
	}
	if got.FailureFor([]evidence.Dimension{wireless.DimensionClients}) != failure.CodeDrifted {
		t.Fatalf("late attempt lost controller failure: %+v", got.States)
	}
}

func TestCurrentLateAttemptScopesSiblingFailure(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	fresh := epoch.Add(time.Hour)
	path := publish(t, root, "fresh", fresh, member(d, fresh, wireless.DimensionClients))
	late := member(d, epoch, wireless.DimensionClients)
	late.Receipt.Failure = failure.CodeIncomplete
	late.Receipt.Dimensions = append(late.Receipt.Dimensions, cache.DimensionReceipt{
		Dimension: wireless.DimensionConfiguration, Status: evidence.StatusFailed, Source: cache.SourceUnavailable,
	})
	publish(t, root, "late", fresh.Add(time.Hour), late)
	got := current(t, path, d)
	if got.FailureFor([]evidence.Dimension{wireless.DimensionConfiguration}) != failure.CodeIncomplete || got.FailureFor([]evidence.Dimension{wireless.DimensionClients}) != "" {
		t.Fatal("late configuration failure crossed the dimension boundary")
	}
}

func TestCurrentLateMismatchWithoutFailureCode(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	fresh := epoch.Add(time.Hour)
	path := publish(t, root, "fresh", fresh, member(d, fresh, wireless.DimensionClients))
	late := member(d, epoch, wireless.DimensionClients)
	late.Capture.Outputs[0].Identity = cache.IdentityMismatch
	late.Receipt = ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionClients}, late.Capture, cache.SourceCollected, nil)
	publish(t, root, "late", fresh.Add(time.Hour), late)
	got := current(t, path, d)
	if !got.Capture.RecordedAt().Equal(fresh) || got.FailureFor([]evidence.Dimension{wireless.DimensionClients}) != failure.CodeDrifted {
		t.Fatalf("late mismatch lost: failure=%s recorded=%v", got.Receipt.Failure, got.Capture.RecordedAt())
	}
}

func TestCurrentUnscopedPlaceholderFailure(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	for _, tc := range []struct {
		name  string
		prior bool
	}{
		{"first attempt", false},
		{"previous answer", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			if tc.prior {
				publish(t, root, "good", epoch, member(d, epoch, wireless.DimensionClients))
			}
			failed := cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeTimeout,
				Dimensions: []cache.DimensionReceipt{{Dimension: wireless.DimensionDot1X, Status: evidence.StatusNotRequested, Source: cache.SourceUnavailable}}}
			path := publish(t, root, "timeout", epoch.Add(time.Minute), environment.Member{Device: d, Receipt: failed})
			got := current(t, path, d)
			if got.FailureFor([]evidence.Dimension{wireless.DimensionClients}) != failure.CodeTimeout || !got.Capture.Empty() {
				t.Fatalf("device timeout hidden: %+v", got.Receipt)
			}
			if tc.prior && (len(got.States) != 1 || got.States[0].CollectionID != "good" || !got.States[0].Fallback) {
				t.Fatalf("lost last trusted answer: %+v", got.States)
			}
		})
	}
}

func TestCurrentMixedCommandFallback(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	prior := member(d, epoch, wireless.DimensionClients)
	path := publish(t, root, "good", epoch, prior)
	at := epoch.Add(time.Minute)
	m := member(d, at, wireless.DimensionClients, wireless.DimensionDot1X)
	old := prior.Capture.Outputs[0]
	old.Command = "previous client details"
	m.Capture.Outputs = append(m.Capture.Outputs, old)
	cmd := cache.CommandReceipt{Command: old.Command, Digest: old.Digest(), ObservedAt: epoch, Source: cache.SourceFallback}
	dr := &m.Receipt.Dimensions[0]
	*dr = cache.SummarizeCommands(dr.Dimension, append(dr.Commands, cmd))
	m.Receipt.Failure = failure.CodeTimeout
	publish(t, root, "mixed", at, m)
	got := current(t, path, d)
	if got.FailureFor([]evidence.Dimension{wireless.DimensionClients}) != failure.CodeTimeout || got.FailureFor([]evidence.Dimension{wireless.DimensionDot1X}) != "" {
		t.Fatalf("wrong failure scope: %+v", got.Receipt)
	}
	if _, ok := got.Capture.Answer(h3c.CommandDot1X); !ok || len(got.Capture.Outputs) != 1 {
		t.Fatal("only unaffected authentication evidence should remain")
	}
}
