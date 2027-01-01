package inspect

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless/diagnose"
	"github.com/gatework/wireless/health"
)

// ErrQuery indicates an invalid or insufficiently constrained read.
var ErrQuery = errors.New("inspect: invalid query")

// Reader is a request-scoped offline view. Devices must come from current
// inventory. Authorize, when set, must allow both current and archived identities.
// An empty inventory always selects zero devices.
type Reader struct {
	Path, Environment      string
	Location               *time.Location
	Devices                []device.Device
	Authorize              func(device.Device) bool
	Models                 diagnose.Options
	Inspector              *health.Inspector
	Freshness              cache.Policy // Per-dimension reuse limits for a current patrol.
	RedundancyExpectations RedundancyExpectations
}

// Controllers discovers attempts and usable answers independently. It does not
// synthesize a snapshot by merging their dimensions.
func (r *Reader) Controllers(ctx context.Context, q Query) (Page[Controller], error) {
	if err := ValidateQuery("controller.list", q); err != nil {
		return Page[Controller]{}, err
	}
	p, err := guarded(ctx, r, func(ctx context.Context) (Page[Controller], error) { return r.controllers(ctx, q, true) })
	if errors.Is(err, fs.ErrNotExist) {
		return r.controllers(ctx, q, false)
	}
	return p, err
}

// Assessments lists only collections with a saved outcome on an authorized device.
func (r *Reader) Assessments(ctx context.Context, q Query) (Page[Assessment], error) {
	if err := ValidateQuery("assessment.list", q); err != nil {
		return Page[Assessment]{}, err
	}
	return guarded(ctx, r, func(ctx context.Context) (Page[Assessment], error) { return r.assessments(ctx, q) })
}

func (r *Reader) controllers(ctx context.Context, q Query, observed bool) (Page[Controller], error) {
	p, err := newPage[Controller](r, q)
	if err != nil {
		return p, err
	}
	current := r.current(q.DeviceKey)
	keys := slices.Sorted(maps.Keys(current))
	p.Scope.Devices = len(keys)
	if len(keys) == 0 {
		return p, environment.ErrReplayUnavailable
	}
	if q.MgmtIP != "" {
		addr := netip.MustParseAddr(q.MgmtIP).Unmap()
		keys = slices.DeleteFunc(keys, func(k string) bool { return current[k].Mgmt.WithZone("").Unmap() != addr })
		p.Scope.Devices = len(keys)
	}
	for _, key := range keys {
		if p.take() {
			p.Rows = append(p.Rows, Controller{DeviceKey: key, Address: current[key].Mgmt.WithZone("")})
		}
	}
	if len(p.Rows) == 0 {
		return p, ctx.Err()
	}
	if !observed {
		p.gap("observation_unavailable")
		return p, ctx.Err()
	}
	pageKeys := make([]string, 0, len(p.Rows))
	for _, row := range p.Rows {
		pageKeys = append(pageKeys, row.DeviceKey)
	}
	allowed, err := r.controllerStates(ctx, pageKeys, nil)
	if err != nil {
		return p, err
	}
	for i := range p.Rows {
		d := &p.Rows[i]
		d.Dimensions = allowed[d.DeviceKey]
		if len(d.Dimensions) == 0 {
			p.gap("observation_unavailable")
		}
		for _, state := range d.Dimensions {
			if state.Fallback || !state.Status.Complete() || state.CollectionID == "" {
				p.gap("observation_incomplete")
			}
		}
	}
	return p, ctx.Err()
}

func (r *Reader) controllerStates(ctx context.Context, keys []string, dims []evidence.Dimension) (map[string][]environment.DimensionState, error) {
	if len(keys) == 0 {
		return nil, environment.ErrReplayUnavailable
	}
	states, err := environment.CurrentDimensionKeys(ctx, r.Path, r.Environment, "wireless", keys, dims)
	if err != nil {
		return nil, err
	}
	return r.visibleStates(ctx, states, keys)
}

func (r *Reader) assessments(ctx context.Context, q Query) (Page[Assessment], error) {
	p, err := newPage[Assessment](r, q)
	if err != nil {
		return p, err
	}
	keys := slices.Sorted(maps.Keys(r.current(q.DeviceKey)))
	if len(keys) == 0 {
		return p, environment.ErrReplayUnavailable
	}
	// A newly added controller may have no saved outcomes yet. Keep it in
	// the denominator so an old subset cannot look like today's full scope.
	p.Scope.Devices = len(keys)
	selected, _ := json.Marshal(keys)
	err = environment.Read(environment.WithPrivateEnvironment(ctx, r.Environment), r.Path, func(db *sql.DB) error {
		var exists bool
		if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='private_outcomes')").Scan(&exists); err != nil {
			return fmt.Errorf("inspect: evaluations: %w", err)
		}
		if !exists {
			return nil
		}
		rows, err := db.QueryContext(ctx, `SELECT p.collection_id,p.device_key,p.device_json
 FROM private_members p JOIN v1_collections c USING(collection_id)
 WHERE c.module='wireless' AND p.device_key IN (SELECT value FROM json_each(?))
 AND EXISTS(SELECT 1 FROM private_outcomes o WHERE o.collection_id=p.collection_id AND o.device_key=p.device_key)
 ORDER BY coalesce(nullif(c.finished_at,''),c.started_at) DESC,p.collection_id DESC,p.device_key`, string(selected))
		if err != nil {
			return fmt.Errorf("inspect: select evaluations: %w", err)
		}
		defer rows.Close()
		var previous string
		var include bool
		var visible [][2]string
		for rows.Next() {
			var id, key string
			var raw []byte
			if err := rows.Scan(&id, &key, &raw); err != nil {
				return fmt.Errorf("inspect: evaluation: %w", err)
			}
			if !r.archived(key, raw) {
				continue
			}
			if previous != id {
				previous, include = id, p.take()
				if include {
					p.Rows = append(p.Rows, Assessment{CollectionID: id})
				}
			}
			if include {
				p.Rows[len(p.Rows)-1].Devices++
				visible = append(visible, [2]string{id, key})
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return assessmentMetadata(ctx, db, keys, visible, p.Rows)
	})
	return p, err
}

func (r *Reader) permits(d device.Device) bool {
	return r.Authorize == nil || r.Authorize(d)
}

func (r *Reader) current(key string) map[string]device.Device {
	out := make(map[string]device.Device)
	for _, d := range r.Devices {
		k := cache.DeviceKey(d, d.Labels["view"])
		if (key == "" || k == key) && r.permits(d) {
			out[k] = d
		}
	}
	return out
}

func (r *Reader) ref(id string) environment.CollectionRef {
	return environment.CollectionRef{Environment: r.Environment, Module: "wireless", ID: id}
}

func newPage[T any](r *Reader, q Query) (Page[T], error) {
	p := Page[T]{Scope: Scope{Environment: r.Environment, CollectionID: q.CollectionID, DeviceKey: q.DeviceKey, Before: q.Before, After: q.After, AuthorizedOnly: true,
		Operation: q.Operation, MgmtIP: q.MgmtIP, APID: q.APID, APIP: q.APIP, InventoryOnly: q.InventoryOnly, Confirmation: q.Confirmation,
		APKey: q.APKey, RadioID: q.RadioID, Rule: q.Rule, Severity: q.Severity},
		Rows: []T{}, Observations: []ObservationRef{}, Gaps: []string{}, Limit: cmp.Or(q.Limit, 50), Offset: q.Offset}
	if q.Weak {
		if r.Models.Roaming.StickyRSSI <= 0 {
			return p, ErrQuery
		}
		p.Scope.WeakBelowDB = r.Models.Roaming.StickyRSSI
	}
	if q.Target != "" {
		target, err := ExactTarget(q.Target, false)
		if err != nil {
			return p, err
		}
		if addr, ok := target.Addr(); ok {
			p.Scope.Target = addr.String()
		} else if mac, ok := target.MAC(); ok {
			p.Scope.Target = mac.String()
		}
	}
	if p.Limit < 1 || p.Limit > 100 || q.Offset < 0 || q.Offset > 2147483647 || q.RadioID < 0 {
		return p, ErrQuery
	}
	return p, nil
}

func (p *Page[T]) take() bool {
	n := p.Total
	p.Total++
	if n < p.Offset {
		return false
	}
	if n-p.Offset >= p.Limit {
		p.NextOffset = p.Offset + p.Limit
		return false
	}
	return true
}
func (p *Page[T]) gap(code string) {
	if !slices.Contains(p.Gaps, code) {
		p.Gaps = append(p.Gaps, code)
		p.EvidenceIssues = append(p.EvidenceIssues, issueFor[T](code))
	}
}

// Only inventory keys are sent to the store. Historical labels can revoke
// access to an old run, even if a controller still has the same device key.
func (r *Reader) authorizedMembers(ctx context.Context, id, key string, expected []string) ([]string, error) {
	if id == "" {
		return nil, ErrQuery
	}
	keys := slices.Sorted(maps.Keys(r.current(key)))
	if expected != nil && !slices.Equal(keys, expected) {
		return nil, errSelectionChanged
	}
	if len(keys) == 0 {
		return nil, environment.ErrReplayUnavailable
	}
	var out []string
	err := r.identities(ctx, keys, []string{id}, func(_, k string) { out = append(out, k) })
	if err != nil {
		return nil, err
	}
	if expected != nil && !slices.Equal(out, expected) {
		return nil, errSelectionChanged
	}
	if len(out) == 0 {
		return nil, environment.ErrReplayUnavailable
	}
	return out, nil
}

func (r *Reader) archived(key string, raw []byte) bool {
	var d device.Device
	return json.Unmarshal(raw, &d) == nil && cache.DeviceKey(d, d.Labels["view"]) == key && r.permits(d)
}

func (r *Reader) identities(ctx context.Context, keys, ids []string, accept func(id, key string)) error {
	if len(keys) == 0 || len(ids) == 0 {
		return ctx.Err()
	}
	selected, _ := json.Marshal(keys)
	runs, _ := json.Marshal(ids)
	return environment.Read(environment.WithPrivateEnvironment(ctx, r.Environment), r.Path, func(db *sql.DB) error {
		rows, err := db.QueryContext(ctx, `SELECT p.collection_id,p.device_key,p.device_json
 FROM private_members p JOIN v1_collections c USING(collection_id)
 WHERE c.module='wireless' AND p.device_key IN (SELECT value FROM json_each(?))
 AND p.collection_id IN (SELECT value FROM json_each(?)) ORDER BY p.collection_id,p.device_key`, string(selected), string(runs))
		if err != nil {
			return fmt.Errorf("inspect: select members: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id, k string
			var raw []byte
			if err := rows.Scan(&id, &k, &raw); err != nil {
				return fmt.Errorf("inspect: member: %w", err)
			}
			if r.archived(k, raw) {
				accept(id, k)
			}
		}
		return rows.Err()
	})
}

type identity struct{ id, key string }

func (r *Reader) visibleStates(ctx context.Context, states []environment.DimensionState, keys []string) (map[string][]environment.DimensionState, error) {
	runs := map[string]bool{}
	for _, s := range states {
		runs[s.AttemptID] = true
		runs[s.CollectionID] = true
	}
	delete(runs, "")
	allowed := map[identity]bool{}
	err := r.identities(ctx, keys, slices.Sorted(maps.Keys(runs)), func(id, key string) { allowed[identity{id, key}] = true })
	if err != nil {
		return nil, err
	}
	out := map[string][]environment.DimensionState{}
	for _, s := range states {
		if !allowed[identity{s.AttemptID, s.DeviceKey}] {
			continue
		}
		if s.CollectionID != "" && !allowed[identity{s.CollectionID, s.DeviceKey}] {
			continue
		}
		out[s.DeviceKey] = append(out[s.DeviceKey], s)
	}
	return out, nil
}
