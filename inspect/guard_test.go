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

func TestGuardedReadRejectsCommitBetweenMemberReads(t *testing.T) {
	t.Parallel()
	r := stationReader(t, stationTable(stationRow("0200-0000-0010", "192.0.2.10")))
	q := Query{CollectionID: "stations", Target: "192.0.2.10"}
	p, err := guarded(t.Context(), r, func(ctx context.Context) (Page[Client], error) {
		first, err := r.Associations(ctx, q)
		if err != nil || first.Total != 1 {
			t.Fatalf("first stable read: %+v, %v", first, err)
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
		return second, nil
	})
	if !errors.Is(err, environment.ErrGenerationChanged) || len(p.Rows) != 0 || len(p.Observations) != 0 {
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
