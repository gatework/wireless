package bootstrap

import (
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestStationClaimConcurrentAndReissued(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	vendor := h3c.New(h3c.Options{})
	controllers := []device.Device{{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.10"), Platform: h3c.Platform}}
	meta := change.Meta{ID: "once", Created: time.Now().UTC()}
	plans, err := action.Batch(meta, action.KindBlock, wireless.MAC{2, 0, 0, 0, 0, 1}, controllers, nil, vendor)
	if err != nil {
		t.Fatal(err)
	}
	id, err := SavePlans(ctx, root, plans, false, StationSelection{})
	if err != nil {
		t.Fatal(err)
	}
	review, err := LoadPlans(ctx, root, id, vendor)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		t.Fatal(err)
	}
	attempt := func() *journal.Attempt {
		t.Helper()
		a, err := journal.StartAttempt(ctx, root, id)
		if err != nil {
			t.Fatal(err)
		}
		if closer, ok := any(a).(io.Closer); ok {
			t.Cleanup(func() { _ = closer.Close() })
		}
		return a
	}
	type claimResult struct {
		attempt, previous string
		err               error
	}
	results := make(chan claimResult, 2)
	for range 2 {
		a := attempt()
		go func() {
			previous, err := claimStation(ctx, st, a, review)
			results <- claimResult{a.ID, previous, err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	if first.err != nil || first.previous != "" || !errors.Is(second.err, ErrStationPending) || second.previous != first.attempt {
		t.Fatalf("concurrent claims: %+v %+v", first, second)
	}
	// Simulate a crash after binding the authorization but before writing
	// any receipt. Reissuing the same digest must not reopen it.
	if again, err := SavePlans(ctx, root, plans, false, StationSelection{}); err != nil || again != id {
		t.Fatalf("reissue: %s %v", again, err)
	}
	if previous, err := claimStation(ctx, st, attempt(), review); !errors.Is(err, ErrStationPending) || previous != first.attempt {
		t.Fatalf("reopened authorization: %s %v", previous, err)
	}
	if err := st.Remove(filepath.Join("plans", claimPath(id))); err != nil {
		t.Fatal(err)
	}
	if _, err := SavePlans(ctx, root, plans, false, StationSelection{}); err != nil {
		t.Fatal(err)
	}
	if _, err := claimStation(ctx, st, attempt(), review); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing claim did not fail closed: %v", err)
	}
}
