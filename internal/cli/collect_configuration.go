package cli

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
)

// Only explicit live configuration collections opt in. Watch, refresh,
// queries, mixed dimensions and all actions keep their own policies.
func (a *app) collectSelected(ctx context.Context, dims []evidence.Dimension, parallel int, quiet bool, maxAge time.Duration, output string) (workflow.Collected, error) {
	if maxAge != 0 || len(dims) != 1 || dims[0] != wireless.DimensionConfiguration {
		return a.collect(ctx, dims, parallel, quiet, maxAge, ops.Notify{}, output)
	}
	cfg, plan, err := a.prepareCollection(ctx, dims, parallel, 0)
	if err != nil {
		return workflow.Collected{}, err
	}
	ctx, finish, err := nboot.BeginCollection(ctx, cfg.Environment, "wireless", "wireless", plan.Plan.Parallel)
	if err != nil {
		return workflow.Collected{}, err
	}
	defer finish()
	plan.admitted = true
	dialer, err := cfg.ConfigurationDialer(ctx)
	if err != nil {
		return workflow.Collected{}, err
	}
	return collectConfiguration(ctx, plan, dialer, func(p collectPreview, d ops.Dialer) (workflow.Collected, error) {
		return a.executeCollection(ctx, cfg, p, workflow.CollectRequest{Dialer: d}, quiet, output)
	})
}

type configurationRound func(collectPreview, ops.Dialer) (workflow.Collected, error)

func collectConfiguration(ctx context.Context, plan collectPreview, dialer ops.Dialer, run configurationRound) (workflow.Collected, error) {
	firstDial := &configurationDialer{Dialer: dialer}
	first, firstErr := run(plan, firstDial)
	if first.CollectionID == "" || first.Summary.Interrupted || ctx.Err() != nil ||
		slices.Contains(failure.Classify(firstErr), failure.CodeStorage) {
		return first, firstErr
	}
	targets := firstDial.retryTargets(plan.Targets, first)
	if len(targets) == 0 {
		return first, firstErr
	}
	select {
	case <-ctx.Done():
		return first, errors.Join(firstErr, ctx.Err())
	case <-time.After(2 * time.Second):
	}
	if err := authorizeRetry(ctx, targets); err != nil {
		return first, errors.Join(firstErr, err)
	}
	plan.Targets = targets
	plan.Plan.Parallel = min(plan.Plan.Parallel, len(targets))
	second, err := run(plan, dialer)
	first.Retry = &workflow.ConfigurationRetry{
		Plan: plan.Plan, CollectionID: second.CollectionID, Publication: second.Publication, ConfigurationIndex: second.ConfigurationIndex,
		Path: second.Path, ExportStatus: second.ExportStatus, Summary: second.Summary, Receipts: second.Receipts, Dimensions: second.Dimensions,
	}
	effective := effectiveCollection(first)
	first.EffectiveSummary = &effective.Summary
	if effective.Summary.Counts[batch.StateSucceeded] == effective.Summary.Requested && onlyTransient(failure.Classify(firstErr)) {
		return first, err
	}
	return first, errors.Join(firstErr, err)
}

func authorizeRetry(ctx context.Context, targets []device.Device) error {
	if allow := operator.DeviceAuthorization(ctx); allow != nil {
		for _, d := range targets {
			if !allow("wireless", d) {
				return failure.New(failure.CodeRejected, "wireless: configuration retry scope")
			}
		}
	}
	return collection.ValidateTargets(ctx, targets)
}

// The receipt cannot distinguish a connection timeout from a command
// deadline. Record the stage without retaining causes or session details.
type configurationDialer struct {
	ops.Dialer
	retryable sync.Map // device key -> bool
}

func (d *configurationDialer) Open(ctx context.Context, target device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	entered := false
	err, closeErr := d.Dialer.Open(ctx, target, func(ctx context.Context, s ops.Session) error {
		entered = true
		return fn(ctx, s)
	})
	codes := failure.Classify(err)
	if err != nil && closeErr == nil && ctx.Err() == nil && onlyTransient(codes) && (!entered || !slices.Contains(codes, failure.CodeTimeout)) {
		d.retryable.Store(cache.DeviceKey(target, target.Labels["view"]), true)
	}
	return err, closeErr
}

func transient(code failure.Code) bool {
	return code == failure.CodeUnreachable || code == failure.CodeClosed || code == failure.CodeTimeout
}

func onlyTransient(codes []failure.Code) bool {
	return len(codes) > 0 && !slices.ContainsFunc(codes, func(code failure.Code) bool { return !transient(code) })
}

func (d *configurationDialer) retryTargets(selected []device.Device, first workflow.Collected) []device.Device {
	keys := map[string]bool{}
	for _, r := range first.Receipts {
		if r.StorageFailure != "" || r.CloseFailure != "" || r.IdentityConflict() || !transient(r.Failure) || len(r.Dimensions) != 1 {
			continue
		}
		dim := r.Dimensions[0]
		if dim.Dimension != wireless.DimensionConfiguration || dim.Status != evidence.StatusFailed || dim.HasFallback() ||
			slices.ContainsFunc(dim.Commands, func(c cache.CommandReceipt) bool {
				return c.Failure != "" && c.Failure != failure.CodeIncomplete && !transient(c.Failure)
			}) {
			continue
		}
		if _, ok := d.retryable.Load(r.DeviceKey()); ok {
			keys[r.DeviceKey()] = true
		}
	}
	failed := map[string]bool{}
	for _, row := range first.Summary.Devices {
		if row.State == batch.StateFailed && onlyTransient(row.Codes) {
			failed[cache.DeviceKey(row.Device, row.Device.Labels["view"])] = true
		}
	}
	var targets []device.Device
	for _, dev := range selected {
		key := cache.DeviceKey(dev, dev.Labels["view"])
		if keys[key] && failed[key] {
			targets = append(targets, dev)
		}
	}
	return targets
}

// Merge only published receipts by inventory identity, never by address or
// by retry order. The presentation view is never saved under either ID.
func effectiveCollection(first workflow.Collected) workflow.Collected {
	r := first.Retry
	if r == nil || r.CollectionID == "" {
		return first
	}
	out := first
	out.Summary.Devices = slices.Clone(first.Summary.Devices)
	out.Summary.Counts = map[batch.State]int{}
	out.Summary.Interrupted = out.Summary.Interrupted || r.Summary.Interrupted
	out.Receipts = slices.Clone(first.Receipts)
	out.Dimensions = maps.Clone(first.Dimensions)
	if out.Dimensions == nil {
		out.Dimensions = make(map[string]map[evidence.Dimension]workflow.DimensionSummary)
	}
	retried := map[string]batch.DeviceSummary{}
	for _, row := range r.Summary.Devices {
		retried[cache.DeviceKey(row.Device, row.Device.Labels["view"])] = row
	}
	receipts := map[string]cache.Receipt{}
	for _, receipt := range r.Receipts {
		receipts[receipt.DeviceKey()] = receipt
	}
	for i, row := range out.Summary.Devices {
		key := cache.DeviceKey(row.Device, row.Device.Labels["view"])
		if replacement, ok := retried[key]; ok {
			out.Summary.Devices[i] = replacement
			out.Dimensions[row.Device.ID] = r.Dimensions[row.Device.ID]
		}
		out.Summary.Counts[out.Summary.Devices[i].State]++
	}
	for i, receipt := range out.Receipts {
		if replacement, ok := receipts[receipt.DeviceKey()]; ok {
			out.Receipts[i] = replacement
		}
	}
	return out
}

func (a *app) printCollectionPaths(res workflow.Collected, quiet bool) {
	if res.Path != "" {
		a.printf(msgCollectPath, res.Path)
	}
	if r := res.Retry; r != nil {
		if !quiet && r.CollectionID != "" {
			a.printf(msgRetryBatch, r.CollectionID, r.Summary.Requested)
		}
		if r.Path != "" {
			a.printf(msgCollectPath, r.Path)
		}
	}
}
