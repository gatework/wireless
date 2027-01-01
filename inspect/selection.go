package inspect

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"

	"github.com/gatework/netops/v2/store/environment"
)

type selectionKey struct{}

type selection struct {
	path, environment, id, filter string
	keys                          []string
}

var errSelectionChanged = errors.New("inspect: selected collection scope changed")

// WithCollectionGuard pairs a single ResolveCollection with its automatic
// follow-up reads. The selected identities stay in process. Each read must
// still authorize both the live inventory and the archived members.
func WithCollectionGuard(ctx context.Context) context.Context {
	return context.WithValue(ctx, selectionKey{}, new(atomic.Pointer[selection]))
}

func selectionGuard(ctx context.Context) *atomic.Pointer[selection] {
	guard, _ := ctx.Value(selectionKey{}).(*atomic.Pointer[selection])
	return guard
}

// Only bind the result of a successful outer read, after any generation
// retries. A second discovery cannot overwrite the request's selection.
func (r *Reader) bindSelection(ctx context.Context, q Query, keys []string, page Page[CollectionChoice]) error {
	guard := selectionGuard(ctx)
	if guard == nil || page.Total != 1 || len(page.Rows) != 1 || !page.Rows[0].Recommended {
		return nil
	}
	s := &selection{path: r.Path, environment: r.Environment, id: page.Rows[0].CollectionID, filter: collectionFilter(q), keys: keys}
	if !guard.CompareAndSwap(nil, s) {
		return environment.ErrGenerationChanged
	}
	return nil
}

func (r *Reader) members(ctx context.Context, id, key string) ([]string, error) {
	guard := selectionGuard(ctx)
	if guard == nil {
		return r.authorizedMembers(ctx, id, key, nil)
	}
	s := guard.Load()
	if s == nil || s.path != r.Path || s.environment != r.Environment || s.id != id {
		return nil, errSelectionChanged
	}
	keys, err := r.authorizedMembers(ctx, id, s.filter, s.keys)
	if err != nil || key == s.filter {
		return keys, err
	}
	// Standalone --ap can narrow a fleet-wide selection to the AP's
	// controller, but only after verifying the whole original scope.
	if s.filter == "" && key != "" && slices.Contains(keys, key) {
		return []string{key}, nil
	}
	return nil, errSelectionChanged
}
