package inspect

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/store/environment"
)

func TestGuardedReadRestartsAfterCommit(t *testing.T) {
	t.Parallel()
	r := stationReader(t, stationTable(stationRow("0200-0000-0010", "192.0.2.10")))
	q := Query{CollectionID: "stations", Target: "192.0.2.10"}
	attempts := 0
	p, err := guarded(t.Context(), r, func(ctx context.Context) (Page[Client], error) {
		attempts++
		first, err := r.Associations(ctx, q)
		if err != nil || first.Total != 1 {
			t.Fatalf("first stable read: %+v, %v", first, err)
		}
		if attempts > 1 {
			return first, nil
		}
		at := time.Date(2025, 1, 1, 1, 0, 0, 0, time.UTC)
		batch := environment.Collection{Module: "wireless", ID: "other", Started: at, Finished: at}
		if err := environment.Publish(ctx, filepath.Dir(r.Path), r.Environment, batch); err != nil {
			t.Fatal(err)
		}
		second, err := r.Associations(ctx, q)
		if err != nil || second.Total != 1 {
			t.Fatalf("second stable read: %+v, %v", second, err)
		}
		second.Total = 99
		return second, nil
	})
	if err != nil || attempts != 2 || len(p.Rows) != 1 || p.Total != 1 {
		t.Fatalf("generation change produced a result: %+v, %v", p, err)
	}
}

func TestGuardedReadMissingDatabase(t *testing.T) {
	t.Parallel()
	r := &Reader{Path: filepath.Join(t.TempDir(), "missing.sqlite"), Environment: "lab"}
	_, err := r.Associations(t.Context(), Query{CollectionID: "stations", Target: "192.0.2.10"})
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected a missing environment, got %v", err)
	}
}

func TestGenerationRetryBudget(t *testing.T) {
	t.Parallel()
	r := stationReader(t, stationTable(stationRow("0200-0000-0010", "192.0.2.10")))
	attempts := 0
	fail := func(context.Context) (Page[Client], error) {
		attempts++
		return Page[Client]{Total: 99}, environment.ErrGenerationChanged
	}
	p, err := guarded(t.Context(), r, fail)
	if attempts != 4 || p.Total != 0 || !errors.Is(err, environment.ErrGenerationChanged) {
		t.Fatalf("attempts=%d total=%d error=%v", attempts, p.Total, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p, err = guarded(ctx, r, func(ctx context.Context) (Page[Client], error) {
		cancel()
		return fail(ctx)
	})
	if attempts != 5 || p.Total != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("retry survived cancellation")
	}
}
