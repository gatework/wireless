package observations

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

// ErrHistoryLimit means no replay could fit the requested member budget.
var ErrHistoryLimit = errors.New("observations: too many historical members")

// History limits private member replay to the selected immutable device keys.
// A non-nil empty Targets list deliberately permits no controllers.
type History struct {
	Path    string
	Targets []device.Device
	Accept  func(d device.Device, prompt string) bool
	// Runs, when non-nil, selects exact batches in caller order instead of
	// filtering by publication time. Replay still checks each command clock.
	Runs       []string
	MaxMembers int // zero means no limit
}

type batchMember struct {
	reference
	digest evidence.Digest
}

// Use the same fixed-width nanosecond timestamps and expression as the
// NetOps collections_newest index. Include a run crossing the start boundary.
const historyTime = "2006-01-02T15:04:05.000000000Z"

const historySQL = `
SELECT collection_id,device_key,started_at,coalesce(digest,'')
FROM v1_collections JOIN v1_members USING(collection_id)
LEFT JOIN collection_hash USING(collection_id)
WHERE module='wireless'
AND coalesce(nullif(finished_at,''),started_at)>=?
AND started_at<?
AND (? IS NULL OR device_key IN (SELECT value FROM json_each(?)))
ORDER BY started_at,collection_id,device_key`

const historyRunsSQL = `
SELECT collection_id,device_key,started_at,coalesce(digest,'')
FROM json_each(?) r JOIN v1_collections c ON c.collection_id=r.value
JOIN v1_members USING(collection_id) LEFT JOIN collection_hash USING(collection_id)
WHERE c.module='wireless'
AND (? IS NULL OR device_key IN (SELECT value FROM json_each(?)))
ORDER BY r.key,device_key`

// Walk pins the list and batch digests once and verifies one member at a time.
// On failure callers must discard any accumulated results.
func (h History) Walk(ctx context.Context, start, end time.Time, visit func(id string, at time.Time, d device.Device, c capture.Capture, r cache.Receipt) error) error {
	if h.Path == "" || h.Targets != nil && len(h.Targets) == 0 || h.Runs != nil && len(h.Runs) == 0 {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("history: %w", err)
		}
		return nil
	}
	name, err := environment.DatabaseName(h.Path)
	if err != nil {
		return fmt.Errorf("history: %w", err)
	}
	refs, err := h.references(environment.WithPrivateEnvironment(ctx, name), start, end)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("history: %w", err)
		}
		m, err := ref.load(ctx, h.Path, name)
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

// Keep callbacks outside the read guard so a concurrent append does not
// invalidate a pinned walk. A restored database may reuse the same IDs.
func (ref batchMember) load(ctx context.Context, path, name string) (environment.Member, error) {
	batch := environment.CollectionRef{Environment: name, Module: "wireless", ID: ref.id}
	var member environment.Member
	err := environment.Read(ctx, path, func(db *sql.DB) error {
		// PinnedMemberInView verifies the private environment and batch.
		m, err := environment.PinnedMemberInView(ctx, db, batch, ref.key)
		if err != nil {
			return err
		}
		var digest evidence.Digest
		const query = "SELECT digest FROM collection_hash WHERE collection_id=?"
		if err := db.QueryRowContext(ctx, query, ref.id).Scan(&digest); err != nil {
			return fmt.Errorf("history: batch digest: %w", err)
		}
		if digest != ref.digest {
			return environment.ErrGenerationChanged
		}
		member = m.Member
		return nil
	})
	if err != nil {
		return environment.Member{}, err
	}
	return member, nil
}

func (h History) selection(keys map[string]bool, start, end time.Time) (string, []any, error) {
	encoded, err := selectionJSON(keys)
	if err != nil {
		return "", nil, err
	}
	query := historySQL
	args := []any{start.UTC().Format(historyTime), end.UTC().Format(historyTime), encoded, encoded}
	if h.Runs != nil {
		runs, err := json.Marshal(h.Runs)
		if err != nil {
			return "", nil, fmt.Errorf("history: encode runs: %w", err)
		}
		query, args = historyRunsSQL, []any{string(runs), encoded, encoded}
	}
	if h.MaxMembers > 0 {
		query += " LIMIT ?"
		args = append(args, h.MaxMembers+1)
	}
	return query, args, nil
}

func (h History) references(ctx context.Context, start, end time.Time) ([]batchMember, error) {
	keys := deviceKeys(h.Targets)
	query, args, err := h.selection(keys, start, end)
	if err != nil {
		return nil, err
	}
	var members []batchMember
	err = environment.Read(ctx, h.Path, func(db *sql.DB) error {
		rows, err := db.QueryContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("history: query: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			if h.MaxMembers > 0 && len(members) == h.MaxMembers {
				return ErrHistoryLimit
			}
			var m batchMember
			var ts string
			if err := rows.Scan(&m.id, &m.key, &ts, &m.digest); err != nil {
				return fmt.Errorf("history: scan: %w", err)
			}
			if h.Targets != nil && !keys[m.key] {
				continue
			}
			if !m.digest.Valid() {
				return fmt.Errorf("history: invalid batch digest: %w", environment.ErrReplayUnavailable)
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
