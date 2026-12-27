package inspect

import (
	"context"
	"database/sql"

	"github.com/gatework/netops/v2/store/environment"
)

type guardKey struct{}

// Each pinned member is verified on its own connection. Keep the generation
// check open across selection, decoding and any subsequent reads so a commit
// between two valid reads invalidates the entire result.
func guarded[T any](ctx context.Context, r *Reader, read func(context.Context) (Page[T], error)) (Page[T], error) {
	if outer, _ := ctx.Value(guardKey{}).(*Reader); outer == r {
		return read(ctx)
	}
	var page Page[T]
	err := environment.ReadSQLite(ctx, r.Path, func(*sql.DB) error {
		var err error
		page, err = read(context.WithValue(ctx, guardKey{}, r))
		return err
	})
	if err != nil {
		return Page[T]{}, err
	}
	return page, nil
}
