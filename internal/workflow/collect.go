package workflow

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

// Store is the capture cache.
type Store interface {
	ops.Snapshots
	LoadCommands(ctx context.Context, host netip.Addr, commands []string) (capture.Capture, bool, error)
	MergeCommands(ctx context.Context, fresh capture.Capture) error
	LockRefresh(ctx context.Context, host netip.Addr) (io.Closer, error)
	LoadAll(ctx context.Context) ([]capture.Capture, error)
}

// Sightings records station sightings for roaming analysis.
type Sightings interface {
	Append(ctx context.Context, obs []roam.Observation) error
}

// CollectRequest collects dimensions from controllers.
type CollectRequest struct {
	Targets    []device.Device
	Dimensions []evidence.Dimension
	Vendor     Vendor
	Dialer     ops.Dialer
	Store      ops.Snapshots
	// Sightings is optional; when set, every fresh client listing is
	// recorded.
	Sightings Sightings
	Workers   int
	Timeout   time.Duration
	Events    batch.Events[capture.Capture]
	// Notify publishes collect.failed for controllers that failed.
	Notify ops.Notify
	Now    func() time.Time
}

// DimensionSummary is how one dimension of one controller decoded.
type DimensionSummary struct {
	Status evidence.Status `json:"status"`
	Facts  int             `json:"facts"`
	Issues []string        `json:"issues,omitempty"`
}

// Collected is the outcome of a collection.
type Collected struct {
	Summary batch.Summary `json:"summary"`
	// Dimensions are keyed by device ID, for the devices that returned a
	// capture.
	Dimensions map[string]map[evidence.Dimension]DimensionSummary `json:"dimensions"`
}

// Collect collects the dimensions into the store and summarizes how each
// requested dimension decoded.
func Collect(ctx context.Context, r CollectRequest) (Collected, error) {
	dims := dimensions(r.Dimensions)
	out := Collected{Dimensions: make(map[string]map[evidence.Dimension]DimensionSummary)}
	var mu sync.Mutex
	// NetOps merges the raw receipts into history after this hook. Only the
	// fresh capture can describe this attempt or contribute sightings.
	observe := func(ctx context.Context, d device.Device, fresh capture.Capture) error {
		snap := r.Vendor.Decode(fresh)
		decoded := summarize(snap, dims)
		mu.Lock()
		out.Dimensions[d.ID] = decoded
		mu.Unlock()
		var decodeErr error
		for _, dim := range dims {
			if !decoded[dim].Status.Complete() {
				decodeErr = failure.New(failure.CodeIncomplete, string(dim))
				break
			}
		}
		return errors.Join(decodeErr, recordSightings(ctx, d, snap, r.Sightings))
	}
	rep, err := ops.Collect(ctx, ops.CollectRequest{
		Devices: r.Targets, Dimensions: dims, Probes: r.Vendor, Dialer: r.Dialer, Snapshots: r.Store,
		Workers: r.Workers, Timeout: r.Timeout, Events: r.Events, Now: r.Now, Notify: r.Notify,
		OnCapture: observe,
	})
	out.Summary = rep.Summary()
	if err != nil {
		return out, fmt.Errorf("workflow: collect: %w", err)
	}
	return out, nil
}

// sightings returns the hook that records a fresh client listing.
func sightings(v Vendor, s Sightings) func(context.Context, device.Device, capture.Capture) error {
	if s == nil {
		return nil
	}
	return func(ctx context.Context, d device.Device, fresh capture.Capture) error {
		return recordSightings(ctx, d, v.Decode(fresh), s)
	}
}

func recordSightings(ctx context.Context, d device.Device, snap *wireless.Snapshot, s Sightings) error {
	if s != nil && snap.Clients.Status.Usable() {
		if err := s.Append(ctx, roam.Observe(snap)); err != nil {
			return fmt.Errorf("workflow: sightings %s: %w", d.ID, err)
		}
	}
	return nil
}

func summarize(s *wireless.Snapshot, dims []evidence.Dimension) map[evidence.Dimension]DimensionSummary {
	out := make(map[evidence.Dimension]DimensionSummary, len(dims))
	for _, d := range dims {
		status, facts, issues := s.Observed(d)
		ds := DimensionSummary{Status: status, Facts: facts}
		for _, i := range issues {
			if !slices.Contains(ds.Issues, i.Code) {
				ds.Issues = append(ds.Issues, i.Code)
			}
		}
		out[d] = ds
	}
	return out
}

func dimensions(dims []evidence.Dimension) []evidence.Dimension {
	if len(dims) == 0 {
		return wireless.Dimensions()
	}
	return dims
}
