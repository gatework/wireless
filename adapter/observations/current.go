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
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless/controller"
)

type reference struct {
	id, key string
	at      time.Time
}

// Keep the latest controller envelope even for a whole-device failure with
// no coverage. Per-dimension attempts and observations come from NetOps.
const currentSQL = `
WITH ranked AS (
 SELECT collection_id,device_key,coalesce(nullif(finished_at,''),started_at) AS at,
 row_number() OVER(PARTITION BY device_key ORDER BY coalesce(nullif(finished_at,''),started_at) DESC,collection_id DESC) AS n
 FROM v1_members JOIN v1_collections USING(collection_id)
 WHERE module='wireless' AND (? IS NULL OR device_key IN (SELECT value FROM json_each(?)))
)
SELECT collection_id,device_key,at FROM ranked WHERE n=1 ORDER BY device_key`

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
	States      []environment.DimensionState
	failures    map[evidence.Dimension]failure.Code
}

// FailureFor excludes optional replay inputs from the requested outcome.
// A whole-controller failure with no dimension history remains visible.
func (latest *Latest) FailureFor(dims []evidence.Dimension) failure.Code {
	if len(dims) == 0 || len(latest.failures) == 0 {
		return latest.Receipt.Failure
	}
	for _, dim := range dims {
		if code := latest.failures[dim]; code != "" {
			return code
		}
	}
	return ""
}

func (latest *Latest) recordFailure(dim evidence.Dimension, code failure.Code) {
	if latest.failures == nil {
		latest.failures = make(map[evidence.Dimension]failure.Code)
	}
	latest.failures[dim] = code
	latest.Receipt.Failure = code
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
	if targets != nil && len(targets) == 0 || dims != nil && len(dims) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("observations: selection: %w", err)
		}
		return []Latest{}, nil
	}
	name, err := environment.DatabaseName(path)
	if err != nil {
		return nil, err
	}
	ctx = environment.WithPrivateEnvironment(ctx, name)
	encoded, err := selectionJSON(deviceKeys(targets))
	if err != nil {
		return nil, err
	}
	var out []Latest
	// The outer read guard rejects a generation change across metadata
	// selection and every pinned read. Discard all partial results on error.
	err = environment.Read(ctx, path, func(db *sql.DB) error {
		states, err := environment.CurrentDimensions(ctx, path, name, "wireless", targets, dims)
		if err != nil {
			return err
		}
		byKey := map[string][]environment.DimensionState{}
		for _, state := range states {
			byKey[state.DeviceKey] = append(byKey[state.DeviceKey], state)
		}
		refs, err := currentReferences(ctx, db, encoded)
		if err != nil {
			return err
		}
		out = slices.Grow(out, len(refs))
		for _, head := range refs {
			ref := environment.CollectionRef{Environment: name, Module: "wireless", ID: head.id}
			current, err := replayCurrent(ctx, db, ref, head.key, byKey[head.key])
			if err != nil {
				return err
			}
			current.PublishedAt = head.at
			out = append(out, current)
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("observations: latest dimensions: %w", err)
	}
	return out, nil
}

// The read-only view has one connection. Release the metadata cursor before
// loading the verified members in that same view.
func currentReferences(ctx context.Context, db *sql.DB, encoded sql.NullString) ([]reference, error) {
	rows, err := db.QueryContext(ctx, currentSQL, encoded, encoded)
	if err != nil {
		return nil, fmt.Errorf("load current controllers: %w", err)
	}
	defer rows.Close()
	var refs []reference
	for rows.Next() {
		var ref reference
		var at string
		if err := rows.Scan(&ref.id, &ref.key, &at); err != nil {
			return nil, fmt.Errorf("scan controller publication: %w", err)
		}
		ref.at, err = time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return nil, fmt.Errorf("parse controller publication: %w", err)
		}
		refs = append(refs, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load current controllers: %w", err)
	}
	return refs, nil
}

// A failed attempt may refer to a previous success for diagnosis. Only
// display the failed attempt in the current view. Never substitute an older
// answer as proof of health, absence, or eligibility for a change.
func replayCurrent(ctx context.Context, db *sql.DB, ref environment.CollectionRef, key string, states []environment.DimensionState) (Latest, error) {
	head, err := environment.PinnedMemberInView(ctx, db, ref, key)
	if err != nil {
		return Latest{}, err
	}
	latest := Latest{Member: head.Member, LastAttempt: head.Receipt.LastAttempt, States: states}
	latest.Receipt.Dimensions = nil
	latest.Capture.Outputs = nil
	// An inventory of skipped probes is still a device-wide failure.
	if head.Receipt.HasRequestedDimension() {
		latest.Receipt.Failure = ""
	}
	loaded := map[string]environment.Member{ref.ID: head.Member}
	load := func(id string) (environment.Member, error) {
		if m, ok := loaded[id]; ok {
			return m, nil
		}
		ref.ID = id
		v, err := environment.PinnedMemberInView(ctx, db, ref, key)
		if err != nil {
			return environment.Member{}, err
		}
		loaded[id] = v.Member
		return v.Member, nil
	}
	for _, state := range states {
		id, err := currentSource(state, load)
		if err != nil {
			return Latest{}, err
		}
		m, err := load(id)
		if err != nil {
			return Latest{}, err
		}
		if err := latest.addDimension(state, m, id); err != nil {
			return Latest{}, err
		}
		// A late publication can carry an older sample and a new controller
		// failure. Identity mismatches need not have a member failure code.
		// Keep the fresher sample but check the attempt independently.
		if id != state.AttemptID {
			attempt, err := load(state.AttemptID)
			if err != nil {
				return Latest{}, err
			}
			code := attempt.Receipt.Failure
			if attempt.Receipt.IdentityConflict() {
				code = failure.CodeDrifted
			}
			if code != state.MemberFailure {
				return Latest{}, failure.New(failure.CodeStorage, "wireless: attempt failure mismatch")
			}
			if code := controller.ReceiptFailure(attempt.Receipt); code != "" {
				latest.recordFailure(state.Dimension, code)
			}
		}
	}
	if len(latest.Receipt.Dimensions) != 0 {
		latest.Receipt.Identity = cache.ObservationIdentity(latest.Receipt.Dimensions)
	}
	return latest, nil
}

// currentSource separates the most recent attempt from a newer verified
// observation that arrived out of order.
func currentSource(state environment.DimensionState, load func(string) (environment.Member, error)) (string, error) {
	id := state.AttemptID
	if state.Status.Complete() && !state.Fallback && state.CollectionID != "" {
		id = state.CollectionID
	} else if state.MemberFailure == failure.CodeDrifted && state.CollectionID != "" {
		attempt, err := load(state.AttemptID)
		if err != nil {
			return "", err
		}
		// A late conflict cannot replace a newer trusted sample. The
		// attempt remains failed and the newer sample is diagnostic only.
		for _, d := range attempt.Receipt.Dimensions {
			if d.Dimension == state.Dimension && d.Status.Complete() &&
				!d.ObservedAt.IsZero() && d.ObservedAt.Before(state.ObservedAt) {
				id = state.CollectionID
			}
		}
	}
	return id, nil
}

func (latest *Latest) addDimension(state environment.DimensionState, m environment.Member, id string) error {
	if m.Receipt.IdentityConflict() {
		latest.recordFailure(state.Dimension, failure.CodeDrifted)
		return nil
	}
	if !m.Receipt.HasRequestedDimension() && m.Receipt.Failure != "" {
		latest.recordFailure(state.Dimension, m.Receipt.Failure)
		return nil
	}
	i := slices.IndexFunc(m.Receipt.Dimensions, func(d cache.DimensionReceipt) bool { return d.Dimension == state.Dimension })
	if i < 0 {
		return failure.New(failure.CodeStorage, "wireless: missing dimension receipt")
	}
	d := m.Receipt.Dimensions[i]
	// The selected state names the effective source, whereas the immutable
	// receipt can summarize a mix of live and fallback commands as collected.
	if d.HasFallback() {
		d.Source = cache.SourceFallback
	}
	if id == state.AttemptID && (state.Source != d.Source || state.Status != d.Status) {
		return failure.New(failure.CodeStorage, "wireless: dimension receipt mismatch")
	}
	// The pinned receipt verifies the command sources. A different attempt
	// cannot supply a missing source for the selected observation.
	if id == state.CollectionID {
		source := state.ObservedSource
		if source == "" && id == state.AttemptID {
			source = state.Source
		}
		if source != d.Source || !d.ObservedAt.Equal(state.ObservedAt) || !d.Status.Complete() {
			return failure.New(failure.CodeStorage, "wireless: observation receipt mismatch")
		}
	}
	latest.Receipt.Dimensions = append(latest.Receipt.Dimensions, d)
	if code := controller.ReceiptFailure(m.Receipt); code != "" {
		latest.recordFailure(state.Dimension, code)
		return nil
	}
	if d.Source == cache.SourceFallback || d.Source == cache.SourceUnavailable {
		code := m.Receipt.Failure
		if code == "" {
			code = failure.CodeIncomplete
		}
		latest.recordFailure(state.Dimension, code)
		return nil
	}
	if !d.Status.Complete() && m.Receipt.Failure != "" {
		latest.recordFailure(state.Dimension, m.Receipt.Failure)
	}
	for _, cmd := range d.Commands {
		if _, ok := latest.Capture.Output(cmd.Command); ok {
			continue
		}
		if o, ok := m.Capture.Output(cmd.Command); ok {
			latest.Capture.Outputs = append(latest.Capture.Outputs, o)
		}
	}
	return nil
}
