package inspect

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/gatework/netops/v2/store/environment"
)

type guardKey struct{}

// Each pinned member is verified on its own connection. Keep the generation
// check open across selection, decoding and any subsequent reads so a commit
// between two valid reads invalidates the entire result.
func guarded[T any](ctx context.Context, r *Reader, read func(context.Context) (T, error)) (T, error) {
	var zero T
	if outer, _ := ctx.Value(guardKey{}).(*Reader); outer == r {
		return read(ctx)
	}
	// A writer in any module can advance the shared database. Only restart
	// the outermost operation, discarding every row from the previous read.
	for _, delay := range [...]time.Duration{0, 100 * time.Millisecond, 300 * time.Millisecond, 900 * time.Millisecond} {
		if delay != 0 {
			select {
			case <-ctx.Done():
				return zero, ctx.Err()
			case <-time.After(delay):
			}
		}
		var page T
		err := environment.ReadSQLite(ctx, r.Path, func(*sql.DB) error {
			var err error
			page, err = read(context.WithValue(ctx, guardKey{}, r))
			return err
		})
		if errors.Is(err, errSelectionChanged) {
			// Retrying only the second read cannot repair a stale selection.
			return zero, environment.ErrGenerationChanged
		}
		if errors.Is(err, environment.ErrGenerationChanged) {
			continue
		}
		if err != nil {
			return zero, err
		}
		return page, nil
	}
	return zero, environment.ErrGenerationChanged
}
