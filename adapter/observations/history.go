package observations

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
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

// Use the same fixed-width nanosecond timestamps and expression as the
// NetOps collections_newest index. Include a run crossing the start boundary.
const historyTime = "2006-01-02T15:04:05.000000000Z"

const historySQL = `
SELECT collection_id,device_key,started_at
FROM v1_collections JOIN v1_members USING(collection_id)
WHERE module='wireless'
AND coalesce(nullif(finished_at,''),started_at)>=?
AND started_at<?
AND (? IS NULL OR device_key IN (SELECT value FROM json_each(?)))
ORDER BY started_at,collection_id,device_key`

// Walk pins the reference list once and verifies one member at a time.
func (h History) Walk(ctx context.Context, start, end time.Time, visit func(id string, at time.Time, d device.Device, c capture.Capture, r cache.Receipt) error) error {
	if h.Path == "" || h.Targets != nil && len(h.Targets) == 0 {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("history: %w", err)
		}
		return nil
	}
	name, err := environment.DatabaseName(h.Path)
	if err != nil {
		return fmt.Errorf("history: %w", err)
	}
	ctx = environment.WithPrivateEnvironment(ctx, name)
	refs, err := h.references(ctx, start, end)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("history: %w", err)
		}
		batch := environment.CollectionRef{Environment: name, Module: "wireless", ID: ref.id}
		m, err := environment.PinnedMember(ctx, h.Path, batch, ref.key)
		if err != nil {
			return err
		}
		if h.Accept != nil && !h.Accept(m.Device, m.Capture.Prompt) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("history: %w", err)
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
		rows, err := db.QueryContext(ctx, historySQL, start.UTC().Format(historyTime), end.UTC().Format(historyTime), encoded, encoded)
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
	return members, nil
}
