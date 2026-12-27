package bootstrap

import (
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestStationClaimConcurrentAndReissued(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	vendor, plans := stationReviewFixture(t)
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
		t.Cleanup(func() { _ = a.Close() })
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

func stationReviewFixture(t *testing.T) (*h3c.Vendor, []*change.Plan[action.State]) {
	t.Helper()
	vendor := h3c.New(h3c.Options{})
	controllers := []device.Device{{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.10"), Platform: h3c.Platform}}
	meta := change.Meta{ID: "once", Created: time.Now().UTC()}
	plans, err := action.Batch(meta, action.KindBlock, wireless.MAC{2, 0, 0, 0, 0, 1}, controllers, nil, vendor)
	if err != nil {
		t.Fatal(err)
	}
	return vendor, plans
}

func TestManagedStationAttemptReport(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := filepath.Join(t.TempDir(), "environments", "lab", "data", "changes", "wireless")
	vendor, plans := stationReviewFixture(t)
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
	a, err := journal.StartAttempt(ctx, root, id)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err := FailStationPreflight(ctx, st, a, review, "operator", "authority"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Read(ctx, filepath.Join("attempts", a.ID, "report.json"), store.DefaultLimit); err != nil {
		t.Fatal(err)
	}
	rep, err := ReadAttempt(ctx, st, a, review)
	if err != nil || rep.Preflight == nil || rep.Preflight.Sent {
		t.Fatalf("preflight: %+v %v", rep.Preflight, err)
	}
}
