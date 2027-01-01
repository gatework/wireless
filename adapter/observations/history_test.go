package observations_test

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestHistoryPinsSelectedMembersInExactTimeOrder(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	other := d
	other.Labels = map[string]string{"view": "other"}
	later := epoch.Add(time.Microsecond)
	path := publish(t, root, "second", later, member(d, later, wireless.DimensionClients))
	publish(t, root, "first", epoch, member(d, epoch, wireless.DimensionClients), member(other, epoch, wireless.DimensionClients))
	h := observations.History{Path: path, Targets: []device.Device{d}}
	var got []string
	err := h.Walk(t.Context(), epoch, epoch.Add(time.Hour), func(id string, at time.Time, _ device.Device, c capture.Capture, r cache.Receipt) error {
		if c.DeviceKey != cache.DeviceKey(d, "") || r.DeviceKey() != c.DeviceKey || !c.RecordedAt().Equal(at) {
			t.Fatalf("wrong member at %s: %v", id, at)
		}
		got = append(got, id)
		if len(got) == 1 {
			at := later.Add(time.Minute)
			publish(t, root, "concurrent", at, member(d, at, wireless.DimensionClients))
		}
		return nil
	})
	if err != nil || !slices.Equal(got, []string{"first", "second"}) {
		t.Fatalf("history = %v, err = %v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var visits int
	err = h.Walk(ctx, epoch, epoch.Add(time.Hour), func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error {
		visits++
		cancel()
		return nil
	})
	if visits != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("visits = %d, err = %v", visits, err)
	}
}

func TestHistoryRejectsReplacedBatch(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	later := epoch.Add(time.Minute)
	for _, tc := range []struct {
		name, env string
		want      error
	}{
		{name: "same environment and IDs", env: "test", want: environment.ErrGenerationChanged},
		{name: "different environment", env: "other", want: environment.ErrReplayUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			path := publish(t, root, "first", epoch, member(d, epoch, wireless.DimensionClients))
			publish(t, root, "second", later, member(d, later, wireless.DimensionClients))

			// A restored copy has the same batch, clock and device identity
			// but a different receipt for the second batch.
			replacement := t.TempDir()
			run := environment.Collection{
				ID: "second", Module: "wireless", Started: later, Finished: later,
				Devices: []environment.Member{member(d, later, wireless.DimensionDot1X)},
			}
			if err := environment.Publish(t.Context(), replacement, tc.env, run); err != nil {
				t.Fatal(err)
			}
			other, err := environment.Path(replacement, tc.env)
			if err != nil {
				t.Fatal(err)
			}
			h := observations.History{Path: path}
			var visited []string
			err = h.Walk(t.Context(), epoch, epoch.Add(time.Hour), func(
				id string, _ time.Time, _ device.Device, _ capture.Capture, _ cache.Receipt,
			) error {
				visited = append(visited, id)
				if id == "first" {
					return os.Rename(other, path)
				}
				return nil
			})
			if !errors.Is(err, tc.want) || !slices.Equal(visited, []string{"first"}) {
				t.Fatalf("visited %v, err = %v", visited, err)
			}
		})
	}
}

func TestHistoryRejectsMissingBatchDigest(t *testing.T) {
	t.Parallel()
	lab, db := newReplayLab(t)
	ctx := t.Context()
	run := lab.collection(t, 0)
	if err := db.Save(ctx, run); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "DELETE FROM collection_hash WHERE collection_id=?", run.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	h := observations.History{Path: lab.path}
	err := h.Walk(ctx, epoch, epoch.Add(time.Hour), func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error {
		t.Fatal("unverified batch reached the visitor")
		return nil
	})
	if !errors.Is(err, environment.ErrReplayUnavailable) {
		t.Fatalf("expected unavailable history, got %v", err)
	}
}

func TestHistoryLimitsCallbacksToOverlappingAcquisitions(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	start, end := epoch, epoch.Add(100*time.Millisecond)
	for id, at := range map[string]time.Time{
		"before": start.Add(-time.Nanosecond), "first": start,
		"last": end.Add(-time.Nanosecond), "after": end,
	} {
		publish(t, root, id, at, member(d, at, wireless.DimensionClients))
	}
	crossing := environment.Collection{ID: "crossing", Module: "wireless", Started: start.Add(-time.Minute), Finished: start,
		Devices: []environment.Member{member(d, start, wireless.DimensionClients)}}
	if err := environment.Publish(t.Context(), root, "test", crossing); err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(root, "test")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	var accepted int
	h := observations.History{Path: path, Accept: func(device.Device, string) bool {
		accepted++
		return true
	}}
	err = h.Walk(t.Context(), start, end, func(id string, _ time.Time, _ device.Device, _ capture.Capture, _ cache.Receipt) error {
		ids = append(ids, id)
		return nil
	})
	if err != nil || accepted != 3 || !slices.Equal(ids, []string{"crossing", "first", "last"}) {
		t.Fatalf("accepted %d, visited %v, err = %v", accepted, ids, err)
	}
}

func TestHistoryRejectsRenamedEnvironment(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	path := publish(t, t.TempDir(), "first", epoch, member(d, epoch, wireless.DimensionClients))
	other := filepath.Join(t.TempDir(), "different.sqlite")
	if err := os.Rename(path, other); err != nil {
		t.Fatal(err)
	}
	h := observations.History{Path: other}
	err := h.Walk(t.Context(), epoch, epoch.Add(time.Hour), func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error {
		t.Fatal("wrong environment reached the visitor")
		return nil
	})
	if !errors.Is(err, environment.ErrReplayUnavailable) {
		t.Fatalf("expected private environment mismatch, got %v", err)
	}
}

func TestHistoryCancellationDuringSelection(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	path := publish(t, t.TempDir(), "first", epoch, member(d, epoch, wireless.DimensionClients))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := observations.History{Path: path, Accept: func(device.Device, string) bool {
		cancel()
		return true
	}}
	err := h.Walk(ctx, epoch, epoch.Add(time.Hour), func(string, time.Time, device.Device, capture.Capture, cache.Receipt) error {
		t.Fatal("visitor called after cancellation")
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestHistoryPinnedRunOrderAndLimit(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	root := t.TempDir()
	path := publish(t, root, "old", epoch, member(d, epoch, wireless.DimensionClients))
	later := epoch.Add(time.Minute)
	publish(t, root, "new", later, member(d, later, wireless.DimensionClients))
	h := observations.History{Path: path, Targets: []device.Device{d}, Runs: []string{"new", "old"}, MaxMembers: 1}
	var ids []string
	visit := func(id string, _ time.Time, _ device.Device, _ capture.Capture, _ cache.Receipt) error {
		ids = append(ids, id)
		return nil
	}
	if err := h.Walk(t.Context(), later, later.Add(time.Hour), visit); !errors.Is(err, observations.ErrHistoryLimit) || len(ids) != 0 {
		t.Fatalf("exceeded member budget = %v, err = %v", ids, err)
	}
	h.MaxMembers = 2
	if err := h.Walk(t.Context(), later, later.Add(time.Hour), visit); err != nil || !slices.Equal(ids, h.Runs) {
		t.Fatalf("ordered pins = %v, err = %v", ids, err)
	}
}
