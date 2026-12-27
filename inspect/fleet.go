package inspect

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
)

// A group decision requires the entire recorded sweep. No count or member
// outside the authorized intersection is returned to the caller.
func (r *Reader) fleetScope(ctx context.Context, id string, selected int) (bool, error) {
	if selected < 2 {
		return false, nil
	}
	var complete bool
	err := environment.Read(environment.WithPrivateEnvironment(ctx, r.Environment), r.Path, func(db *sql.DB) error {
		if err := db.QueryRowContext(ctx, "SELECT count(*)=? FROM v1_members WHERE collection_id=?", selected, id).Scan(&complete); err != nil {
			return fmt.Errorf("inspect: check sweep membership: %w", err)
		}
		return nil
	})
	return complete, err
}

type sampleWindow struct {
	first, last time.Time
}

func (w *sampleWindow) add(at time.Time) {
	if w.first.IsZero() || at.Before(w.first) {
		w.first = at
	}
	if at.After(w.last) {
		w.last = at
	}
}
func (w *sampleWindow) aligned() bool {
	return wireless.SessionTimeVerified(w.first, w.last)
}
