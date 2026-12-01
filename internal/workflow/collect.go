package workflow

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

// Sightings records station sightings for roaming analysis.
type Sightings interface {
	Append(ctx context.Context, obs []roam.Observation) error
}

// DimensionSummary is how one dimension of one controller decoded.
type DimensionSummary struct {
	Status evidence.Status `json:"status"`
	Facts  int             `json:"facts"`
	Issues []string        `json:"issues,omitempty"`
}

// Collected is the outcome of a collection.
type Collected struct {
	Summary  batch.Summary   `json:"summary"`
	Receipts []cache.Receipt `json:"receipts"`
	// Dimensions are keyed by device ID, for the devices that returned a
	// capture.
	Dimensions map[string]map[evidence.Dimension]DimensionSummary `json:"dimensions"`
}

// SummarizeCollection combines transport receipts with domain parser coverage.
// A successful command with an incomplete wireless table is a partial result.
func SummarizeCollection(v Vendor, dims []evidence.Dimension, caps []capture.Capture, f Freshness) Collected {
	dims = dimensions(dims)
	out := Collected{
		Summary:    batch.Summary{Schema: batch.SchemaVersion, Requested: len(f.Controllers), Counts: map[batch.State]int{}},
		Dimensions: make(map[string]map[evidence.Dimension]DimensionSummary, len(caps)),
	}
	captured := make(map[netip.Addr]capture.Capture, len(caps))
	for _, c := range caps {
		captured[c.Host] = c
	}
	devices := map[netip.Addr]batch.DeviceSummary{}
	for _, round := range f.Rounds {
		out.Summary.Interrupted = out.Summary.Interrupted || round.Interrupted
		for _, row := range round.Devices {
			devices[row.Device.Mgmt] = row
		}
	}
	for _, c := range f.Controllers {
		r := c.Receipt
		if r == nil {
			continue
		}
		row, ran := devices[r.Device.Mgmt]
		if !ran {
			row = batch.DeviceSummary{Device: r.Device, State: batch.StateSucceeded}
		}
		row.Persisted = r.Stored
		if r.Failure != "" && !slices.Contains(row.Codes, r.Failure) {
			row.Codes = append(row.Codes, r.Failure)
		}
		var snap *wireless.Snapshot
		if raw, ok := captured[r.Device.Mgmt]; ok {
			snap = v.Decode(raw)
			out.Dimensions[r.Device.ID] = summarize(snap, dims)
		}
		if !c.Observe(snap, dims) && len(row.Codes) == 0 {
			row.Codes = append(row.Codes, failure.CodeIncomplete)
		}
		if len(row.Codes) > 0 && row.State != batch.StateSkipped {
			row.State = batch.StateFailed
		}
		out.Summary.Counts[row.State]++
		out.Summary.Devices = append(out.Summary.Devices, row)
		out.Receipts = append(out.Receipts, *r)
	}
	return out
}

// observeCapture records station sightings and rejects successful command
// transport when the wireless parser could not verify the returned table.
func observeCapture(v Vendor, s Sightings, dims []evidence.Dimension) func(context.Context, device.Device, capture.Capture) error {
	return func(ctx context.Context, d device.Device, c capture.Capture) error {
		snap := v.Decode(c)
		if s != nil && snap.Clients.Status.Usable() {
			if err := s.Append(ctx, roam.Observe(snap)); err != nil {
				return fmt.Errorf("workflow: sightings %s: %w", d.ID, err)
			}
		}
		for _, dim := range dims {
			commands := ops.Commands(v, d, []evidence.Dimension{dim})
			if !slices.ContainsFunc(commands, func(cmd string) bool { _, ok := c.Answer(cmd); return ok }) {
				continue
			}
			status, _, _ := snap.Observed(dim)
			if !status.Complete() {
				return failure.New(failure.CodeIncomplete, string(dim))
			}
		}
		return nil
	}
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
