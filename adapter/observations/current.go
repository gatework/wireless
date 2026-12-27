// Package observations reads immutable wireless collection members from the
// versioned NetOps environment views. Only NetOps opens and verifies payloads.
package observations

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

type reference struct{ id, key string }

// Rank attempts, including failed attempts, before replay. A client-only
// watch run supersedes the client listing but never erases the last sweep.
// NetOps stores UTC RFC3339Nano. Removing the terminal Z makes shorter
// fractions sort before their extensions, without julianday's rounding.
const currentSQL = `
WITH attempts AS (
 SELECT collection_id,device_key,coalesce(dimension,'') AS dim,failure,
 rtrim(coalesce(nullif(finished_at,''),started_at),'Z') AS at
 FROM v1_members JOIN v1_collections USING(collection_id)
 LEFT JOIN v1_coverage USING(collection_id,device_key)
 WHERE module='wireless' AND (? IS NULL OR device_key IN (SELECT value FROM json_each(?)))
), ranked AS (
 SELECT collection_id,device_key,dim,failure,at,
 row_number() OVER (PARTITION BY device_key,dim ORDER BY at DESC,collection_id DESC) AS dr,
 dense_rank() OVER (PARTITION BY device_key ORDER BY at DESC,collection_id DESC) AS mr
 FROM attempts
)
SELECT collection_id,device_key,dim,mr,at FROM ranked r WHERE (dr=1 OR mr=1)
AND NOT EXISTS (SELECT 1 FROM ranked f WHERE f.device_key=r.device_key
 AND f.dim='' AND f.failure!='' AND f.mr<r.mr)
ORDER BY device_key,mr,collection_id`

type selection struct {
	ref    reference
	latest bool
	at     time.Time
	dims   []evidence.Dimension
}

func deviceKeys(targets []device.Device) map[string]bool {
	keys := make(map[string]bool, len(targets))
	for _, d := range targets {
		keys[cache.DeviceKey(d, d.Labels["view"])] = true
	}
	return keys
}

// Latest distinguishes batch publication from the most recent device attempt.
// A batch that only reuses cached observations still has a publication time.
type Latest struct {
	environment.Member
	LastAttempt time.Time
	PublishedAt time.Time
}

// Bind the complete selection as a single parameter even for large fleets.
// An absent selection deliberately permits standalone replay.
func selectionJSON(keys map[string]bool) (sql.NullString, error) {
	if len(keys) == 0 {
		return sql.NullString{}, nil
	}
	body, err := json.Marshal(slices.Sorted(maps.Keys(keys)))
	if err != nil {
		return sql.NullString{}, fmt.Errorf("encode device selection: %w", err)
	}
	return sql.NullString{String: string(body), Valid: true}, nil
}

// Current returns one composite per device, pinned to a single set of
// collection IDs. Nil permits standalone replay. An explicit empty selection
// never grants access to the whole environment.
func Current(ctx context.Context, path string, targets []device.Device, dims []evidence.Dimension) ([]Latest, error) {
	if targets != nil && len(targets) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("observations: current: %w", err)
		}
		return []Latest{}, nil
	}
	keys := deviceKeys(targets)
	var refs []selection
	err := environment.Read(ctx, path, func(db *sql.DB) error {
		encoded, err := selectionJSON(keys)
		if err != nil {
			return err
		}
		rows, err := db.QueryContext(ctx, currentSQL, encoded, encoded)
		if err != nil {
			return fmt.Errorf("query dimensions: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var ref reference
			var dim evidence.Dimension
			var mr int
			var at string
			if err := rows.Scan(&ref.id, &ref.key, &dim, &mr, &at); err != nil {
				return fmt.Errorf("scan dimensions: %w", err)
			}
			if len(keys) > 0 && !keys[ref.key] || mr != 1 && !slices.Contains(dims, dim) {
				continue
			}
			if len(refs) == 0 || refs[len(refs)-1].ref != ref {
				ts, err := time.Parse(time.RFC3339Nano, at+"Z")
				if err != nil {
					return fmt.Errorf("attempt timestamp: %w", err)
				}
				refs = append(refs, selection{ref: ref, latest: mr == 1, at: ts})
			}
			s := &refs[len(refs)-1]
			s.dims = append(s.dims, dim)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("list dimensions: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("observations: latest dimensions: %w", err)
	}
	return replay(ctx, path, refs)
}

func replay(ctx context.Context, path string, refs []selection) ([]Latest, error) {
	var out []Latest
	for _, s := range refs {
		m, err := environment.LoadMember(ctx, path, s.ref.id, s.ref.key)
		if err != nil {
			return nil, err
		}
		if s.latest {
			out = append(out, Latest{Member: m, LastAttempt: m.Receipt.LastAttempt, PublishedAt: s.at})
			continue
		}
		dst := &out[len(out)-1]
		// A controller-wide failure without dimension coverage is an unknown
		// attempt. It cannot be replaced by an earlier success.
		if len(dst.Receipt.Dimensions) == 0 && dst.Receipt.Failure != "" {
			continue
		}
		for _, d := range m.Receipt.Dimensions {
			if !slices.Contains(s.dims, d.Dimension) {
				continue
			}
			dst.Receipt.Dimensions = append(dst.Receipt.Dimensions, d)
			for _, cmd := range d.Commands {
				if _, ok := dst.Capture.Output(cmd.Command); ok {
					continue
				}
				if o, ok := m.Capture.Output(cmd.Command); ok {
					dst.Capture.Outputs = append(dst.Capture.Outputs, o)
				}
			}
		}
	}
	return out, nil
}
