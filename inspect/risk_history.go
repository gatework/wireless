package inspect

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

// Read only the authorized (collection, device) pairs on this page. The
// aggregate never selects subject paths, device output or historical policy
// text for display. A linked decision is a discovery hint, not a replay.
const assessmentMetadataSQL = `SELECT o.collection_id, o.device_key, o.rule, o.policy,
 count(*), count(*) FILTER (WHERE o.status IN ('pass','fail') AND o.observed_at = v.observed_at),
 coalesce(v.observation_id,''), coalesce(v.sequence,-1), coalesce(v.observed_at,'')
 FROM json_each(?) visible
 JOIN private_outcomes o ON o.collection_id=json_extract(visible.value,'$[0]')
  AND o.device_key=json_extract(visible.value,'$[1]')
 LEFT JOIN v1_observations v ON v.observation_id=o.observation_id
  AND v.collection_id=o.collection_id AND v.device_key=o.device_key AND v.status='complete'
 GROUP BY o.collection_id,o.device_key,o.rule,o.policy,v.observation_id`

func assessmentMetadata(ctx context.Context, db *sql.DB, scope []string, visible [][2]string, page []Assessment) error {
	if len(visible) == 0 {
		return nil
	}
	rules, err := catalog()
	if err != nil {
		return err
	}
	batches := make(map[string]*Assessment, len(page))
	witnesses := make(map[string]map[string]bool, len(page))
	for i := range page {
		page[i].PolicyIDs = []string{}
		batches[page[i].CollectionID] = &page[i]
		witnesses[page[i].CollectionID] = make(map[string]bool)
	}
	keys, _ := json.Marshal(visible)
	rows, err := db.QueryContext(ctx, assessmentMetadataSQL, string(keys))
	if err != nil {
		return fmt.Errorf("inspect: assessment metadata: %w", err)
	}
	defer rows.Close()
	now := time.Now()
	for rows.Next() {
		var id, key, rule, policy, ref, stamp string
		var total, linked, sequence int
		if err := rows.Scan(&id, &key, &rule, &policy, &total, &linked, &ref, &sequence, &stamp); err != nil {
			return fmt.Errorf("inspect: assessment coverage: %w", err)
		}
		row := batches[id]
		row.Outcomes += total
		if _, ok := rules[assess.RuleID(rule)]; !ok || !evidence.Digest(policy).Valid() {
			continue
		}
		row.PolicyIDs = append(row.PolicyIDs, policy)
		if linked == 0 || sequence < 0 || ref != environment.ObservationID(id, key, sequence) {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil || at.IsZero() || at.After(now) {
			continue
		}
		row.LinkedOutcomes += linked
		witnesses[id][key] = true
		if row.FirstObservedAt.IsZero() || at.Before(row.FirstObservedAt) {
			row.FirstObservedAt = at.UTC()
		}
		if at.After(row.LastObservedAt) {
			row.LastObservedAt = at.UTC()
		}
	}
	// Compare the actual keys before discarding them. Multiple passing
	// outcomes on one controller cannot stand in for another controller.
	required := make(map[string]bool, len(scope))
	for _, key := range scope {
		required[key] = true
	}
	for id, row := range batches {
		row.LinkedDevices = len(witnesses[id])
		row.LinkedScopeComplete = len(required) > 0 && maps.Equal(witnesses[id], required)
		slices.Sort(row.PolicyIDs)
		row.PolicyIDs = slices.Compact(row.PolicyIDs)
	}
	return rows.Err()
}
