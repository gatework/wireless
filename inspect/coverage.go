package inspect

import (
	"context"
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
)

// Coverage lists every known dimension, including those never requested.
type Coverage struct {
	DeviceKey  string              `json:"device_key"`
	Address    netip.Addr          `json:"address"`
	Dimensions []DimensionCoverage `json:"dimensions"`
}

// DimensionCoverage separates age from acquisition. A fallback may also
// be stale. TTL is measured from the observation, never the last attempt.
type DimensionCoverage struct {
	Dimension  evidence.Dimension          `json:"dimension"`
	State      string                      `json:"state"`
	TTLSeconds int64                       `json:"ttl_seconds"`
	ExpiresAt  time.Time                   `json:"expires_at,omitzero"`
	Record     *environment.DimensionState `json:"record,omitempty"`
}

// Coverage uses the same current and historical authorization as Controllers.
// Dimension records are discovery metadata, not a cross-batch snapshot.
func (r *Reader) Coverage(ctx context.Context, q Query) (Page[Coverage], error) {
	var p Page[Coverage]
	if err := ValidateQuery("coverage", q); err != nil {
		return p, err
	}
	page, err := r.Controllers(ctx, q)
	if err != nil {
		return p, err
	}
	p = Page[Coverage]{Scope: page.Scope, Total: page.Total, Offset: page.Offset, Limit: page.Limit, NextOffset: page.NextOffset, Observations: page.Observations, Gaps: page.Gaps, EvidenceIssues: page.EvidenceIssues, Rows: []Coverage{}}
	now := time.Now()
	for _, c := range page.Rows {
		states := make(map[evidence.Dimension]*environment.DimensionState, len(c.Dimensions))
		for i, s := range c.Dimensions {
			states[s.Dimension] = &c.Dimensions[i]
		}
		row := Coverage{DeviceKey: c.DeviceKey, Address: c.Address}
		for _, d := range wireless.Dimensions() {
			cell := dimensionCoverage(now, r.Freshness, d, states[d])
			switch cell.State {
			case "fresh":
			case "missing", "failed":
				p.gap("incomplete_" + string(d))
			default:
				p.gap(cell.State)
			}
			row.Dimensions = append(row.Dimensions, cell)
		}
		p.Rows = append(p.Rows, row)
	}
	return p, ctx.Err()
}

func dimensionCoverage(now time.Time, policy cache.Policy, d evidence.Dimension, s *environment.DimensionState) DimensionCoverage {
	ttl := policy.TTLOf(d)
	cell := DimensionCoverage{Dimension: d, Record: s, TTLSeconds: int64(ttl / time.Second)}
	switch {
	case s == nil:
		cell.State = "missing"
	case s.CollectionID == "":
		cell.State = "failed"
	default:
		if !s.ObservedAt.IsZero() && ttl > 0 {
			cell.ExpiresAt = s.ObservedAt.Add(ttl)
		}
		cell.State = (patrolClocks{now: now}).check(s.ObservedAt, ttl)
		if cell.State == "" {
			cell.State = "fresh"
		}
	}
	return cell
}
