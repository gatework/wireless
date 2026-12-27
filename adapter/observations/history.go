package observations

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
)

// History limits private member replay to the selected immutable device keys.
// A non-nil empty Targets list deliberately permits no controllers.
type History struct {
	Path    string
	Targets []device.Device
	Accept  func(d device.Device, prompt string) bool
}

type batchMember struct {
	reference
	at time.Time
}

// Include attempts crossing the start boundary. As in currentSQL, compare
// UTC RFC3339Nano without the final Z to preserve exact fractional ordering.
// A disjoint collection must never reach Accept: it can affect the scope
// reported by the CLI even when all its command timestamps are out of range.
const historySQL = `
SELECT collection_id,device_key,started_at
FROM v1_collections JOIN v1_members USING(collection_id)
WHERE module='wireless'
AND rtrim(coalesce(nullif(finished_at,''),started_at),'Z')>=rtrim(?,'Z')
AND rtrim(started_at,'Z')<rtrim(?,'Z')
AND (? IS NULL OR device_key IN (SELECT value FROM json_each(?)))`

// Walk pins the reference list once and verifies one member at a time.
func (h History) Walk(ctx context.Context, start, end time.Time, visit func(id string, at time.Time, d device.Device, c capture.Capture, r cache.Receipt) error) error {
	if h.Path == "" || h.Targets != nil && len(h.Targets) == 0 {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("history: %w", err)
		}
		return nil
	}
	refs, err := h.references(ctx, start, end)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("history: %w", err)
		}
		m, err := environment.LoadMember(ctx, h.Path, ref.id, ref.key)
		if err != nil {
			return err
		}
		if h.Accept != nil && !h.Accept(m.Device, m.Capture.Prompt) {
			continue
		}
		if err := visit(ref.id, ref.at, m.Device, m.Capture, m.Receipt); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("history: %w", err)
	}
	return nil
}

func (h History) references(ctx context.Context, start, end time.Time) ([]batchMember, error) {
	keys := deviceKeys(h.Targets)
	var members []batchMember
	err := environment.Read(ctx, h.Path, func(db *sql.DB) error {
		encoded, err := selectionJSON(keys)
		if err != nil {
			return err
		}
		rows, err := db.QueryContext(ctx, historySQL, start.UTC().Format(time.RFC3339Nano), end.UTC().Format(time.RFC3339Nano), encoded, encoded)
		if err != nil {
			return fmt.Errorf("history: query: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var m batchMember
			var ts string
			if err := rows.Scan(&m.id, &m.key, &ts); err != nil {
				return fmt.Errorf("history: scan: %w", err)
			}
			if h.Targets != nil && !keys[m.key] {
				continue
			}
			m.at, err = time.Parse(time.RFC3339Nano, ts)
			if err != nil {
				return fmt.Errorf("history: timestamp: %w", err)
			}
			members = append(members, m)
		}
		return rows.Err()
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("observations: select history: %w", err)
	}
	// Order only selected references, with all members of each batch adjacent.
	slices.SortFunc(members, func(a, b batchMember) int {
		return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.id, b.id), cmp.Compare(a.key, b.key))
	})
	return members, nil
}
