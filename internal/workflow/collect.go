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

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/controller"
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
	// Export receives the evidence chosen for this run and its receipt before
	// the current group is released. A failed device can have an empty capture.
	Export  func(context.Context, capture.Capture, cache.Receipt) error
	Workers int
	Timeout time.Duration
	// MaxAge permits reuse of complete observations for this device and view. Zero forces a fresh collection.
	MaxAge time.Duration
	// Refresh overrides MaxAge with the cache command’s TTL and retry policy.
	Refresh *cache.Policy
	OnPlan  func(devices int)
	Events  batch.Events[capture.Capture]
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

// CollectionPlan describes the resolved scope. It contains no vendor commands.
type CollectionPlan struct {
	Requested []evidence.Dimension `json:"requested_dimensions"`
	Parallel  int                  `json:"parallel"`
	MaxAge    string               `json:"max_age"`
	Scope     string               `json:"scope"`
}

// Collected is the outcome of a collection.
type Collected struct {
	// Retry is a separate publication. The original summary and receipts
	// always describe the first collection, including recovered failures.
	Retry              *ConfigurationRetry `json:"retry,omitempty"`
	EffectiveSummary   *batch.Summary      `json:"effective_summary,omitempty"`
	ConfigurationIndex string              `json:"configuration_index,omitempty"`
	SightingsStatus    string              `json:"sightings_status,omitempty"`
	Plan               CollectionPlan      `json:"plan"`
	Publication        string              `json:"publication"`
	ExportStatus       string              `json:"export_status,omitempty"`
	// Freshness feeds the CLI envelope. Keep the original skip decision and
	// attempt separately from the projection of selected evidence.
	Freshness    []ControllerFreshness `json:"-"`
	CollectionID string                `json:"collection_id,omitempty"`
	Path         string                `json:"path,omitempty"`
	Summary      batch.Summary         `json:"summary"`
	Receipts     []cache.Receipt       `json:"receipts"`
	// Dimensions are keyed by device ID, for the devices that returned a
	// capture.
	Dimensions map[string]map[evidence.Dimension]DimensionSummary `json:"dimensions"`
}

// ConfigurationRetry is the single targeted live retry, with its own
// receipts, publication status and optional export.
type ConfigurationRetry struct {
	Plan               CollectionPlan                                     `json:"plan"`
	CollectionID       string                                             `json:"collection_id,omitempty"`
	Publication        string                                             `json:"publication"`
	ConfigurationIndex string                                             `json:"configuration_index,omitempty"`
	Path               string                                             `json:"path,omitempty"`
	ExportStatus       string                                             `json:"export_status,omitempty"`
	Summary            batch.Summary                                      `json:"summary"`
	Receipts           []cache.Receipt                                    `json:"receipts"`
	Dimensions         map[string]map[evidence.Dimension]DimensionSummary `json:"dimensions"`
}

// Collect collects the dimensions into the store and summarizes how each
// requested dimension decoded.
func Collect(ctx context.Context, r CollectRequest) (Collected, error) {
	dims := dimensions(r.Dimensions)
	out := Collected{Receipts: make([]cache.Receipt, 0, len(r.Targets)), Dimensions: make(map[string]map[evidence.Dimension]DimensionSummary)}
	if r.MaxAge < 0 {
		return out, fmt.Errorf("workflow: negative collection max age")
	}
	if r.MaxAge > 0 || r.Export != nil || r.Refresh != nil {
		err := r.collectBounded(ctx, dims, &out)
		return out, err
	}
	if r.OnPlan != nil && len(r.Targets) > 0 {
		r.OnPlan(len(r.Targets))
	}
	var mu sync.Mutex
	// NetOps merges the raw receipts into history after this hook. Only the
	// fresh capture can describe this attempt or contribute sightings.
	observe := func(ctx context.Context, d device.Device, fresh capture.Capture) error {
		snap, err := r.Vendor.DecodeContext(ctx, fresh)
		if err != nil {
			return err
		}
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
		OnCapture: observe, RequireIdentity: true,
		OnReceipt: func(receipt cache.Receipt) {
			reconcileDecodedDimensions(&receipt, out.Dimensions[receipt.Device.ID])
			out.Receipts = append(out.Receipts, receipt)
		},
	})
	out.Summary = rep.Summary()
	if err != nil {
		return out, fmt.Errorf("workflow: collect: %w", err)
	}
	return out, nil
}

// collectBounded uses the shared per-controller refresh lock and per-dimension
// scheduler. A historical fallback is appropriate for a query, but cannot
// satisfy an explicit collection. Exclude it before the shared source choice.
func (r CollectRequest) collectBounded(ctx context.Context, dims []evidence.Dimension, out *Collected) error {
	now := r.Now
	if now == nil {
		now = time.Now
	}
	policy := cache.Policy{Mode: cache.ModeAuto, DefaultTTL: r.MaxAge}
	if r.Refresh != nil {
		policy = *r.Refresh
	} else if r.MaxAge == 0 {
		policy.Mode, policy.DefaultTTL = cache.ModeLive, time.Minute
	}
	// NetOps validates any asserted key before binding an untagged reply.
	eligible := func(ctx context.Context, d device.Device, c capture.Capture) (map[evidence.Dimension]bool, error) {
		valid, err := decodedTables(ctx, r.Vendor, c, dims)
		if err != nil {
			return nil, err
		}
		for _, dim := range policy.Stale(now(), ops.Recorded(r.Vendor, d, c, dims), dims) {
			delete(valid, dim)
		}
		// NetOps verifies tagged captures against the device key. Older forced
		// collections have untagged bodies and a separate, identity-bound receipt.
		if c.DeviceKey == "" {
			st, _, err := r.Store.Status(ctx, d.Mgmt)
			if err != nil {
				return nil, err
			}
			proveCollectedDimensions(valid, st.Receipt, ops.Receipt(d, r.Vendor, dims, c, cache.SourceCollected, nil))
		}
		return valid, ctx.Err()
	}
	observer := freshObserver{vendor: r.Vendor, sightings: r.Sightings, dims: dims}
	if policy.Mode == cache.ModeLive {
		observer.live = make(map[string]map[evidence.Dimension]DimensionSummary)
	}
	out.Summary = batch.Summary{Schema: batch.SchemaVersion, Requested: len(r.Targets), Counts: map[batch.State]int{}}
	err := ops.Read(ctx, ops.RefreshRequest{
		Devices: r.Targets, Dimensions: dims, Probes: r.Vendor, Dialer: r.Dialer, Snapshots: r.Store, Policy: policy,
		Workers: r.Workers, Timeout: r.Timeout, Now: now, Events: r.Events, Notify: r.Notify, OnPlan: r.OnPlan,
		Eligible: eligible, OnCapture: observer.observe, RequireIdentity: policy.Mode == cache.ModeLive,
	}, func(group ops.Refreshed) error {
		return out.addCollectedGroup(ctx, r, &observer, group)
	})
	out.Summary.Interrupted = out.Summary.Interrupted || ctx.Err() != nil
	return err
}

// An address alone cannot attest an untagged observation. Require the same
// ID, platform and view, plus every command's digest and observation time.
func proveCollectedDimensions(valid map[evidence.Dimension]bool, stored *cache.Receipt, raw cache.Receipt) {
	if stored == nil || !stored.Stored || stored.DeviceKey() != raw.DeviceKey() || controller.ReceiptFailure(*stored) != "" {
		clear(valid)
		return
	}
	for _, dim := range raw.Dimensions {
		if !slices.ContainsFunc(stored.Dimensions, func(proof cache.DimensionReceipt) bool {
			return proof.Dimension == dim.Dimension && proof.Status.Complete() && slices.Equal(proof.Commands, dim.Commands)
		}) {
			delete(valid, dim.Dimension)
		}
	}
}

// A mixed read can replace entire tables with cached evidence. Decode the
// selected capture in that case, or if the live hook failed before decoding.
func (o *freshObserver) summary(ctx context.Context, id string, c capture.Capture) (map[evidence.Dimension]DimensionSummary, error) {
	if o.live != nil {
		o.mu.Lock()
		decoded := o.live[id]
		delete(o.live, id)
		o.mu.Unlock()
		if decoded != nil {
			return decoded, ctx.Err()
		}
	}
	snap, err := o.vendor.DecodeContext(ctx, c)
	if err != nil {
		return nil, err
	}
	return summarize(snap, o.dims), nil
}

func (out *Collected) addCollectedGroup(ctx context.Context, r CollectRequest, observer *freshObserver, group ops.Refreshed) error {
	attempts := make(map[string]batch.DeviceSummary)
	for _, round := range group.Rounds {
		out.Summary.Interrupted = out.Summary.Interrupted || round.Interrupted
		for _, row := range round.Devices {
			attempts[row.Device.ID] = row
		}
	}
	chosen := make(map[netip.Addr]capture.Capture, len(group.Captures))
	for _, c := range group.Captures {
		chosen[c.Host] = c
	}
	for _, fr := range group.Freshness {
		c := chosen[fr.Device.Mgmt]
		if !c.Empty() {
			decoded, err := observer.summary(ctx, fr.Device.ID, c)
			if err != nil {
				return err
			}
			out.Dimensions[fr.Device.ID] = decoded
		}
		receipt := out.recordController(observer.dims, fr, attempts[fr.Device.ID])
		if r.Refresh != nil {
			fr.Receipt, fr.Failure = &receipt, receipt.Failure
			out.Freshness = append(out.Freshness, controllerFreshness(fr))
		}
		if r.Export != nil {
			if err := r.Export(ctx, c, receipt); err != nil {
				return err
			}
		}
	}
	return nil
}

func (out *Collected) recordController(dims []evidence.Dimension, fr cache.Freshness, row batch.DeviceSummary) cache.Receipt {
	receipt := *fr.Receipt
	if row.Device.ID == "" {
		row = batch.DeviceSummary{Device: fr.Device, State: batch.StateSucceeded}
		if receipt.Failure == failure.CodeCancelled {
			row.State = batch.StateSkipped
		}
	}
	row.Persisted = receipt.Stored
	if fr.Attempt != nil {
		receipt.ApplyAttempt(*fr.Attempt)
	}
	reconcileDecodedDimensions(&receipt, out.Dimensions[fr.Device.ID])
	for _, dim := range dims {
		if receipt.Failure == "" && !out.Dimensions[fr.Device.ID][dim].Status.Complete() {
			receipt.Failure = failure.CodeIncomplete
		}
	}
	if code := receipt.Failure; code != "" {
		if !slices.Contains(row.Codes, code) {
			row.Codes = append(row.Codes, code)
		}
		if row.State != batch.StateSkipped {
			row.State = batch.StateFailed
		}
	}
	out.Receipts = append(out.Receipts, receipt)
	out.Summary.Counts[row.State]++
	out.Summary.Devices = append(out.Summary.Devices, row)
	return receipt
}

// reconcileDecodedDimensions retains transport failures and lowers a successful
// probe to the coverage established by its domain decoder.
func reconcileDecodedDimensions(receipt *cache.Receipt, decoded map[evidence.Dimension]DimensionSummary) {
	for i := range receipt.Dimensions {
		dim := &receipt.Dimensions[i]
		if summary, ok := decoded[dim.Dimension]; ok && dim.Status.Complete() {
			dim.Status = summary.Status
		}
	}
}

// recordSightings appends only usable rows from this capture.
func recordSightings(ctx context.Context, d device.Device, snap *wireless.Snapshot, s Sightings) error {
	if s != nil && snap.Clients.Status.Usable() {
		obs := roam.Observe(snap)
		key := cache.DeviceKey(d, d.Labels["view"])
		for i := range obs {
			obs[i].DeviceKey = key
		}
		if err := s.Append(ctx, obs); err != nil {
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
