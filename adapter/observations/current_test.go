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
