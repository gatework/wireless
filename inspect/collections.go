package inspect

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

// CollectionChoice describes current coverage, not a guarantee that decoding
// or correlating the pinned evidence will succeed. Never substitute AttemptID.
type CollectionChoice struct {
	CollectionID    string               `json:"collection_id"`
	Devices         int                  `json:"devices"`
	CompleteDevices int                  `json:"complete_devices"`
	FirstObservedAt time.Time            `json:"first_observed_at"`
	LastObservedAt  time.Time            `json:"last_observed_at"`
	Missing         []evidence.Dimension `json:"missing_dimensions"`
	Fallback        bool                 `json:"fallback"`
	Recommended     bool                 `json:"recommended"`
	Reasons         []string             `json:"reasons"`
}

// PrimaryDimensions identifies the evidence that selects a batch. Optional
// corroboration (e.g. client counts on APs) must still use the same batch.
func PrimaryDimensions(operation, rule string) []evidence.Dimension {
	if rule != "" {
		if operation != "risk.list" && operation != "risk.summary" {
			return nil
		}
		// Fleet coverage is derived from the individual client tables.
		// There is no separate fleet_clients command in the store.
		if rule == string(health.RuleDuplicateMAC) {
			return []evidence.Dimension{clients}
		}
		rules, err := catalog()
		if err != nil {
			return nil
		}
		// Supplemental inputs are checked during replay, never stitched in
		// from another collection or required to discover a rule's evidence.
		return slices.Clone(rules[assess.RuleID(rule)].Requires)
	}
	switch operation {
	case "ap.list", "ap.get", "ap.peers", "radio.list":
		return []evidence.Dimension{aps}
	case "client.list", "client.associations", "client.diagnose":
		return []evidence.Dimension{clients}
	case "bss.list":
		return []evidence.Dimension{wireless.DimensionBSS}
	case "auth.sessions":
		return []evidence.Dimension{wireless.DimensionDot1X, wireless.DimensionMAC}
	case "config.aps", "config.services":
		return []evidence.Dimension{configDim}
	case "ap.check", "radio.check":
		return []evidence.Dimension{aps, configDim}
	case "service.check":
		return []evidence.Dimension{wireless.DimensionBSS, configDim, aps}
	case "controller.get", "risk.list", "risk.summary":
		return wireless.Dimensions()
	}
	return nil
}

type coverage struct {
	window                   sampleWindow
	devices, complete        int
	counts                   map[evidence.Dimension]int
	fallback, reused, future bool
}

// CollectionChoices computes the decision over all visible devices before
// paging. A repeated dimension cannot compensate for a missing one.
func CollectionChoices(rows []Controller, operation, rule string) []CollectionChoice {
	required := PrimaryDimensions(operation, rule)
	if len(required) == 0 {
		return nil
	}
	mustCollect := operation == "ap.peers" || operation == "client.associations" || operation == "client.diagnose" || operation == "risk.list" || operation == "risk.summary"
	byID := map[string]*coverage{}
	now := time.Now()
	for _, row := range rows {
		seen := map[string]map[evidence.Dimension]bool{}
		for _, state := range row.Dimensions {
			id, d := state.CollectionID, state.Dimension
			if id == "" || state.ObservedAt.IsZero() || !slices.Contains(required, d) {
				continue
			}
			if byID[id] == nil {
				byID[id] = &coverage{counts: map[evidence.Dimension]int{}}
			}
			c := byID[id]
			c.window.add(state.ObservedAt)
			// A transport failure on another command must not invalidate this dimension.
			c.fallback = c.fallback || state.Fallback || !state.Status.Complete() || state.AttemptID != id || state.ObservedSource == cache.SourceFallback
			c.future = c.future || state.ObservedAt.After(now)
			c.reused = c.reused || mustCollect && state.ObservedSource != cache.SourceCollected
			if seen[id] == nil {
				seen[id] = map[evidence.Dimension]bool{}
			}
			if !seen[id][d] {
				c.counts[d]++
				seen[id][d] = true
			}
		}
		for id, dims := range seen {
			c := byID[id]
			c.devices++
			if len(dims) == len(required) {
				c.complete++
			}
		}
	}
	return rankChoices(byID, required, len(rows), rule)
}

func rankChoices(byID map[string]*coverage, required []evidence.Dimension, total int, rule string) []CollectionChoice {
	choices := make([]CollectionChoice, 0, len(byID))
	for id, c := range byID {
		v := CollectionChoice{
			CollectionID: id, Devices: c.devices, CompleteDevices: c.complete,
			FirstObservedAt: c.window.first, LastObservedAt: c.window.last,
			Fallback: c.fallback, Missing: []evidence.Dimension{}, Reasons: []string{},
		}
		for _, d := range required {
			if c.counts[d] < total {
				v.Missing = append(v.Missing, d)
			}
		}
		if len(byID) > 1 {
			v.Reasons = append(v.Reasons, "multiple_collections")
		}
		if len(v.Missing) > 0 {
			v.Reasons = append(v.Reasons, "incomplete_coverage")
		}
		if c.fallback {
			v.Reasons = append(v.Reasons, "observation_incomplete")
		}
		if c.reused {
			v.Reasons = append(v.Reasons, "collected_required")
		}
		if c.future {
			v.Reasons = append(v.Reasons, "future_observation")
		}
		if rule == string(health.RuleDuplicateMAC) {
			switch {
			case total < 2:
				v.Reasons = append(v.Reasons, "fleet_scope_required")
			case !c.window.aligned():
				v.Reasons = append(v.Reasons, "observation_time_mismatch")
			}
		}
		v.Recommended = len(v.Reasons) == 0
		choices = append(choices, v)
	}
	slices.SortFunc(choices, func(a, b CollectionChoice) int {
		return cmp.Or(b.LastObservedAt.Compare(a.LastObservedAt), cmp.Compare(a.CollectionID, b.CollectionID))
	})
	return choices
}

// ResolveCollection reads only the authorized discovery index. The outer
// guard covers the complete fleet, including controllers beyond page one.
func (r *Reader) ResolveCollection(ctx context.Context, q Query) (Page[CollectionChoice], error) {
	if err := ValidateQuery("collection.resolve", q); err != nil {
		return Page[CollectionChoice]{}, err
	}
	var keys []string
	page, err := guarded(ctx, r, func(ctx context.Context) (Page[CollectionChoice], error) {
		p, err := newPage[CollectionChoice](r, q)
		if err != nil {
			return p, err
		}
		keys, err = r.collectionKeys(q)
		if err != nil {
			return p, err
		}
		p.Scope.Devices = len(keys)
		p.Scope.RequiredDimensions = PrimaryDimensions(q.Operation, q.Rule)
		if q.Rule == string(health.RulePingPong) {
			p.gap("roaming_history_required")
			return p, ctx.Err()
		}
		choices, err := r.candidates(ctx, keys, p.Scope)
		if err != nil {
			return p, err
		}
		for _, v := range choices {
			for _, code := range v.Reasons {
				p.gap(code)
			}
			if p.take() {
				p.Rows = append(p.Rows, v)
			}
		}
		if p.Total == 0 {
			p.gap("observation_unavailable")
		}
		return p, ctx.Err()
	})
	if err == nil {
		if err := r.bindSelection(ctx, q, keys, page); err != nil {
			return Page[CollectionChoice]{}, err
		}
	}
	return page, err
}

// For ap.peers the device identifies one end of the tunnel. Both the
// anchor and any corroborating controllers must be visible to the caller.
func collectionFilter(q Query) string {
	if q.Operation == "ap.peers" {
		return ""
	}
	return q.DeviceKey
}

func (r *Reader) collectionKeys(q Query) ([]string, error) {
	current := r.current(collectionFilter(q))
	if _, ok := current[q.DeviceKey]; len(current) == 0 || q.DeviceKey != "" && !ok {
		return nil, environment.ErrReplayUnavailable
	}
	return slices.Sorted(maps.Keys(current)), nil
}

func (r *Reader) candidates(ctx context.Context, keys []string, scope Scope) ([]CollectionChoice, error) {
	allowed, err := r.controllerStates(ctx, keys, scope.RequiredDimensions)
	if err != nil {
		return nil, err
	}
	rows := make([]Controller, len(keys))
	for i, k := range keys {
		rows[i] = Controller{DeviceKey: k, Dimensions: allowed[k]}
	}
	choices := CollectionChoices(rows, scope.Operation, scope.Rule)
	if scope.Operation == "ap.peers" && scope.DeviceKey != "" {
		// Score the full scope first, then omit unusable links to a batch
		// discovered solely on a different controller.
		choices = slices.DeleteFunc(choices, func(c CollectionChoice) bool {
			return !slices.ContainsFunc(allowed[scope.DeviceKey], func(s environment.DimensionState) bool {
				return s.CollectionID == c.CollectionID
			})
		})
	}
	// Only one otherwise eligible batch needs a membership check. A
	// scoped subset must not certify a fleet-wide claim.
	if scope.Rule == string(health.RuleDuplicateMAC) && len(choices) == 1 && choices[0].Recommended {
		full, err := r.fleetScope(ctx, choices[0].CollectionID, len(keys))
		if err != nil {
			return nil, err
		}
		if !full {
			choices[0].Recommended = false
			choices[0].Reasons = append(choices[0].Reasons, "fleet_scope_required")
		}
	}
	return choices, nil
}
