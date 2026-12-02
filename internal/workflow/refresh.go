package workflow

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"

	"github.com/gatework/wireless"
)

// Policy adds wireless observation ages and the collection deadline to the shared cache policy.
type Policy struct {
	cache.Policy
	Timeout time.Duration
}

// DefaultPolicy supplies the age markers shown when inspecting saved observations.
func DefaultPolicy() Policy {
	return Policy{Policy: cache.Policy{Mode: cache.ModeAuto, DefaultTTL: 30 * time.Minute, TTL: map[evidence.Dimension]time.Duration{
		wireless.DimensionClients: 5 * time.Minute, wireless.DimensionDot1X: 5 * time.Minute, wireless.DimensionMAC: 5 * time.Minute,
		wireless.DimensionBlocked: 10 * time.Minute, wireless.DimensionAccessPoints: 30 * time.Minute, wireless.DimensionBSS: 30 * time.Minute,
		wireless.DimensionConflicts: time.Hour, wireless.DimensionConfiguration: 24 * time.Hour,
	}}, Timeout: 45 * time.Second}
}

// Validate checks the policy.
func (p Policy) Validate() error {
	if p.Timeout <= 0 {
		return fmt.Errorf("workflow: invalid cache timeout")
	}
	if err := p.Policy.Validate(); err != nil {
		return fmt.Errorf("workflow: %w", err)
	}
	return nil
}

// CollectRequest names the selected controllers and requested wireless observations.
type CollectRequest struct {
	Targets    []device.Device
	Dimensions []evidence.Dimension
	Vendor     Vendor
	// Dialer may be nil when a query permits reuse of verified observations.
	Dialer    ops.Dialer
	Cache     ops.Snapshots
	Sightings Sightings
	Policy    Policy
	Workers   int
	Events    batch.Events[capture.Capture]
	Notify    ops.Notify
	// OnPlan receives the number of controllers scheduled for refresh.
	OnPlan func(controllers int)
	Now    func() time.Time
}

// Freshness describes the observations behind one query.
type Freshness struct {
	Mode                cache.Mode            `json:"mode"`
	CollectionRequested bool                  `json:"collection_requested"`
	Supplemental        []cache.Receipt       `json:"supplemental_receipts,omitempty"`
	Controllers         []ControllerFreshness `json:"controllers"`
	Rounds              []batch.Summary       `json:"-"`
}

// ControllerFreshness covers every selected controller, including failures.
type ControllerFreshness struct {
	Host    string               `json:"host"`
	Oldest  time.Time            `json:"oldest,omitzero"`
	Stale   []evidence.Dimension `json:"stale,omitempty"`
	Missing []evidence.Dimension `json:"missing,omitempty"`
	Skipped cache.Skip           `json:"skipped,omitempty"`
	Failure failure.Code         `json:"failure,omitempty"`
	// LastCollectionFailure describes a later failed attempt when saved observations are still available.
	LastCollectionFailure failure.Code   `json:"last_collection_failure,omitempty"`
	Receipt               *cache.Receipt `json:"receipt,omitempty"`
}

// Collect returns the evidence authorized for this request. The durable store
// may also retain older successful commands for subsequent saved-data queries.
func Collect(ctx context.Context, r CollectRequest) ([]capture.Capture, Freshness, error) {
	// Keep explicit collections in the same probe order as cache refresh groups.
	dims := slices.Sorted(slices.Values(dimensions(r.Dimensions)))

	req := ops.RefreshRequest{
		Devices: r.Targets, Dimensions: dims, Probes: r.Vendor, Dialer: r.Dialer, Snapshots: r.Cache,
		Policy: r.Policy.Policy, Workers: r.Workers, Events: r.Events, OnPlan: r.OnPlan, Now: r.Now,
		OnCapture: observeCapture(r.Vendor, r.Sightings, dims), Timeout: r.Policy.Timeout, Notify: r.Notify,
	}
	if req.Policy.Mode == cache.ModeAuto {
		req.Eligible = func(ctx context.Context, _ device.Device, c capture.Capture) (map[evidence.Dimension]bool, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			snap := r.Vendor.Decode(c)
			out := make(map[evidence.Dimension]bool, len(dims))
			for _, dim := range dims {
				status, _, _ := snap.Observed(dim)
				out[dim] = status.Complete()
			}
			return out, nil
		}
	}
	res, err := ops.Refresh(ctx, req)
	if ctx.Err() != nil {
		return nil, Freshness{}, ctx.Err()
	}
	if err != nil {
		reported := req.Policy.Mode == cache.ModeLive && len(res.Receipts) == len(req.Devices) &&
			slices.ContainsFunc(res.Receipts, func(r cache.Receipt) bool { return r.Failure != "" })
		if !reported {
			return nil, Freshness{}, err
		}
	}
	f := Freshness{Mode: r.Policy.Mode, CollectionRequested: true, Rounds: res.Rounds}
	for _, fr := range res.Freshness {
		c := ControllerFreshness{Host: fr.Device.Mgmt.String(), Oldest: fr.Oldest, Stale: fr.Stale, Skipped: fr.Skipped, Failure: fr.Failure, Receipt: fr.Receipt}
		f.Controllers = append(f.Controllers, c)
	}
	return res.Captures, f, nil
}

// Saved describes local evidence without creating a store or contacting inventory.
func Saved(caps []capture.Capture, targets []device.Device, statuses map[netip.Addr]cache.Status, dims []evidence.Dimension, v Vendor, p Policy, now time.Time) Freshness {
	dims = dimensions(dims)
	f := Freshness{Mode: cache.ModeOffline}
	seen := make(map[netip.Addr]bool)
	ids := make(map[netip.Addr]device.Device, len(targets))
	for _, d := range targets {
		ids[d.Mgmt] = d
	}
	for _, c := range caps {
		d, ok := ids[c.Host]
		if !ok {
			d = device.Device{ID: c.Host.String(), Mgmt: c.Host}
		}
		e := cache.Entry{Device: d}
		e.Recorded = ops.Recorded(v, e.Device, c, dims)
		fresh := p.Fresh(now, e, dims, cache.Decision{}, false)
		receipt := ops.Receipt(e.Device, v, dims, c, cache.SourceStored, nil)
		receipt.Stored = true
		f.Controllers = append(f.Controllers, ControllerFreshness{Host: c.Host.String(), Oldest: fresh.Oldest, Stale: fresh.Stale, LastCollectionFailure: statuses[c.Host].Failure, Receipt: &receipt})
		seen[c.Host] = true
	}
	for _, d := range targets {
		if !seen[d.Mgmt] {
			code := statuses[d.Mgmt].Failure
			if code == failure.CodeUnset {
				code = failure.CodeIncomplete
			}
			receipt := ops.Receipt(d, v, dims, capture.Capture{}, cache.SourceUnavailable, failure.New(code, "missing snapshot"))
			f.Controllers = append(f.Controllers, ControllerFreshness{Host: d.Mgmt.String(), Missing: dims, Failure: code, Receipt: &receipt})
		}
	}
	slices.SortFunc(f.Controllers, func(a, b ControllerFreshness) int {
		return netip.MustParseAddr(a.Host).Compare(netip.MustParseAddr(b.Host))
	})
	return f
}

// RecordedAt returns when dimension d of capture c was last answered.
func RecordedAt(v Vendor, c capture.Capture, d evidence.Dimension) (time.Time, bool) {
	at, ok := ops.Recorded(v, device.Device{Mgmt: c.Host}, c, []evidence.Dimension{d})[d]
	return at, ok
}

// Observe records domain completeness after decoding the selected evidence.
func (c *ControllerFreshness) Observe(s *wireless.Snapshot, dims []evidence.Dimension) bool {
	c.Missing = nil
	parsed := make(map[evidence.Dimension]evidence.Status, len(dims))
	for _, dim := range dims {
		status := evidence.StatusNotRequested
		if s != nil {
			status, _, _ = s.Observed(dim)
		}
		if !status.Complete() {
			c.Missing = append(c.Missing, dim)
		}
		parsed[dim] = status
	}
	if c.Receipt == nil {
		return c.Failure == "" && len(c.Missing) == 0
	}
	for i := range c.Receipt.Dimensions {
		dr := &c.Receipt.Dimensions[i]
		status, requested := parsed[dr.Dimension]
		if !requested {
			continue
		}
		if dr.Status.Complete() {
			dr.Status = status
		}
		if !dr.ObservedAt.IsZero() && (c.Oldest.IsZero() || dr.ObservedAt.Before(c.Oldest)) {
			c.Oldest = dr.ObservedAt
		}
	}
	return c.Failure == "" && len(c.Missing) == 0
}
