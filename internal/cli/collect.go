package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/batch"
	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

// errIncomplete marks a run whose evidence is partial; it exits 1.
var errIncomplete = errors.New("cli: incomplete")

func (a *app) collectCommand() *cobra.Command {
	var dims []string
	var output string
	var maxAge time.Duration
	var parallel int
	var quiet, dryRun bool
	cmd := &cobra.Command{
		Use: "collect", Short: shortCollect, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := ncli.ValidateCollection(true, maxAge); err != nil {
				return err
			}
			selected, err := parseDimensions(dims)
			if err != nil {
				return err
			}
			if dryRun {
				return a.previewCollect(cmd.Context())
			}
			res, err := a.collect(cmd.Context(), selected, parallel, quiet, maxAge, ops.Notify{}, output)
			return a.finishCollect(res, err, selected, quiet)
		},
	}
	ncli.CollectionFlags(cmd.Flags(), nil, &maxAge)
	cmd.Flags().StringArrayVar(&dims, "dimension", nil, flagDimension)
	cmd.Flags().BoolVar(&quiet, "quiet", false, "隐藏采集进度及成功摘要")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, flagCollectPreview)
	cmd.Flags().StringVarP(&output, "output", "o", "", flagCollectOutput)
	cmd.Flags().IntVar(&parallel, "parallel", 0, flagParallel)
	return cmd
}

func (a *app) finishCollect(res workflow.Collected, err error, selected []evidence.Dimension, quiet bool) error {
	if err != nil && len(res.Summary.Devices) == 0 {
		return err
	}
	a.checkReceipts(res.Receipts)
	if slices.Contains(failure.Classify(err), failure.CodeStorage) {
		_ = term.Printf(a.env.Stderr, msgCollectionStorage)
	}
	if a.json {
		if err := a.emitJSON(res); err != nil {
			return err
		}
	} else {
		if len(selected) == 0 {
			selected = wireless.Dimensions()
		}
		if err := writeCollectSummary(a.env.Stderr, res, selected, quiet); err != nil {
			return err
		}
		if err := renderCollect(a, res); err != nil {
			return err
		}
		if res.Path != "" {
			a.printf(msgCollectPath, res.Path)
		}
	}
	if err != nil || res.Summary.Interrupted || res.Summary.Counts[batch.StateSucceeded] != res.Summary.Requested {
		return errIncomplete
	}
	return nil
}

type collectPreview struct {
	Targets        []device.Device `json:"targets"`
	DynamicPending bool            `json:"dynamic_pending,omitempty"`
}

func (a *app) previewCollect(ctx context.Context) error {
	cfg, err := a.loadConfig(ctx, bootstrap.Options{Offline: true, Current: true})
	if err != nil {
		return err
	}
	targets, err := a.targets(ctx, cfg)
	if errors.Is(err, bootstrap.ErrNoTargets) {
		targets = []device.Device{}
	} else if err != nil {
		return err
	}
	pending := cfg.DynamicInventory()
	if a.json {
		if err := a.emitJSON(collectPreview{Targets: targets, DynamicPending: pending}); err != nil {
			return err
		}
	} else {
		for _, d := range targets {
			a.printf("%s\n", d.Label())
		}
		if pending {
			_ = term.Printf(a.env.Stderr, msgPreviewPending)
		}
	}
	if pending {
		return term.WithIssue(errIncomplete, term.Issue{Code: "inventory_incomplete", Reason: "dynamic_pending"})
	}
	return nil
}

// Watch always collects a new round.
func (a *app) collectNotify(ctx context.Context, dims []evidence.Dimension, parallel int, quiet bool, n ops.Notify) (workflow.Collected, error) {
	return a.collect(ctx, dims, parallel, quiet, 0, n, "")
}

func (a *app) collect(ctx context.Context, dims []evidence.Dimension, parallel int, quiet bool, maxAge time.Duration, n ops.Notify, output string) (res workflow.Collected, err error) {
	return a.collectWithPolicy(ctx, dims, parallel, quiet, maxAge, n, output, nil)
}

func (a *app) collectWithPolicy(ctx context.Context, dims []evidence.Dimension, parallel int, quiet bool, maxAge time.Duration, n ops.Notify, output string, refresh *cache.Policy) (res workflow.Collected, err error) {
	cfg, err := a.loadConfig(ctx, bootstrap.Options{Reuse: maxAge > 0})
	if err != nil {
		return workflow.Collected{}, err
	}
	if cfg.Cache.Mode == workflow.ModeOffline {
		return workflow.Collected{}, bootstrap.ErrOffline
	}
	targets, err := a.targets(ctx, cfg)
	if err != nil {
		return workflow.Collected{}, err
	}
	dialer, err := cfg.Dialer(ctx)
	if err != nil {
		return workflow.Collected{}, err
	}
	st, err := cfg.RuntimeStore(targets)
	if err != nil {
		return workflow.Collected{}, err
	}
	if parallel <= 0 {
		parallel = cfg.Parallel
	}
	if err := nbootstrap.PrepareFileLimit(ctx, min(parallel, len(targets))); err != nil {
		return workflow.Collected{}, err
	}
	req := workflow.CollectRequest{
		Targets: targets, Dimensions: dims, Vendor: cfg.Vendor(), Dialer: dialer,
		MaxAge: maxAge, Refresh: refresh, Store: st, Sightings: cfg.Sightings(), Workers: parallel, Now: a.env.Now, Notify: n,
	}
	layout := nbootstrap.Env{App: "wireless", Home: a.env.Home, Environ: nbootstrap.Environ(a.env.Environ)}
	var export *bootstrap.CollectionExport
	var exportErr error
	if output != "" {
		export, err = bootstrap.NewCollectionExport(output, layout.EnvironmentName(cfg.Environment), a.env.Now)
		if err != nil {
			return workflow.Collected{}, err
		}
		req.Export = func(ctx context.Context, c capture.Capture, r cache.Receipt) error {
			exportErr = export.Write(ctx, c, r)
			return exportErr
		}
	}
	collection := environment.NewCollection("wireless", a.env.Now())
	started := time.Now()
	defer func() {
		logCollection(ctx, ncli.OperationLogger(ctx), layout.EnvironmentName(cfg.Environment), started, res, err)
	}()
	spool := environment.NewCaptureSpool(layout.TempDir(layout.EnvironmentName(cfg.Environment)))
	defer func() {
		if closeErr := spool.Close(); closeErr != nil {
			err = errors.Join(err, failure.Wrap(failure.CodeStorage, "discard staged captures", closeErr))
		}
	}()
	if layout.DatabaseTarget(layout.EnvironmentName(cfg.Environment)) != "" {
		stageCaptures(&req, &spool)
	}
	res, err = a.runCollection(ctx, req, quiet)
	if export != nil {
		if exportErr != nil || len(res.Receipts) != len(targets) {
			return workflow.Collected{}, errors.Join(err, exportErr, errors.New("wireless: incomplete collection export"), export.Discard())
		}
		res.Path, exportErr = export.Finish(ctx, res)
		if exportErr != nil {
			return workflow.Collected{}, errors.Join(err, exportErr, export.Discard())
		}
	}
	if writeErr := a.publishCollection(ctx, layout, cfg, collection, &spool, &res); writeErr != nil {
		err = errors.Join(err, failure.Wrap(failure.CodeStorage, "publish collection", writeErr))
	}
	return res, err
}

func (a *app) runCollection(ctx context.Context, req workflow.CollectRequest, quiet bool) (workflow.Collected, error) {
	// The progress renderer owns a goroutine. Start it only after export
	// preflight, so even a rejected output directory cannot leak a worker.
	var progress *term.BatchProgress
	req.Events, progress, req.OnPlan = a.collectProgress(ctx, quiet)
	res, err := workflow.Collect(ctx, req)
	if progress != nil {
		progress.Close()
		err = errors.Join(err, progress.Err())
	}
	return res, err
}

func stageCaptures(req *workflow.CollectRequest, spool *environment.CaptureSpool) {
	original := req.Export
	req.Export = func(ctx context.Context, c capture.Capture, r cache.Receipt) error {
		if err := spool.Put(ctx, c); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return failure.Wrap(failure.CodeStorage, "stage collection", err)
		}
		if original != nil {
			return original(ctx, c, r)
		}
		return nil
	}
}

func (a *app) collectProgress(ctx context.Context, quiet bool) (batch.Events[capture.Capture], *term.BatchProgress, func(int)) {
	var events batch.Events[capture.Capture]
	var progress *term.BatchProgress
	var onPlan func(int)
	if !quiet {
		progress = term.NewBatchProgress(ctx, a.env.Stderr, slices.Contains(a.env.Environ, "TERM=dumb"))
		onPlan = func(count int) { progress.Begin("采集控制器", count) }
		events.Started = func(d device.Device) { progress.Start(d.Mgmt) }
		events.Finished = func(r batch.Result[capture.Capture]) {
			progress.Finish(r.Device.Mgmt, r.State == batch.StateSucceeded)
		}
	}
	return events, progress, onPlan
}

func renderCollect(a *app, res workflow.Collected) error {
	t := newTable(headCollect...)
	for _, d := range res.Summary.Devices {
		dims := res.Dimensions[d.Device.ID]
		var parts []string
		for _, dim := range sortedDims(dims) {
			ds := dims[dim]
			value := "未知"
			if ds.Status.Usable() {
				value = strconv.Itoa(ds.Facts)
			}
			parts = append(parts, fmt.Sprintf("%s=%s/%s", collectLabels[dim], value, statusWords[string(ds.Status)]))
		}
		codes := make([]string, len(d.Codes))
		for i, c := range d.Codes {
			codes[i] = term.Chinese().Text(string(c))
		}
		t.add(d.Device.Label(), statusWords[string(d.State)], durationCell(time.Duration(d.DurationMS)*time.Millisecond),
			strings.Join(parts, " "), dash(strings.Join(codes, "，")))
	}
	return t.render(a.env.Stdout)
}

func parseDimensions(names []string) ([]evidence.Dimension, error) {
	known := wireless.Dimensions()
	out := make([]evidence.Dimension, 0, len(names))
	for _, n := range names {
		d := evidence.Dimension(n)
		if !slices.Contains(known, d) {
			return nil, fmt.Errorf("%w: unknown dimension %q", ncli.ErrUsage, n)
		}
		out = append(out, d)
	}
	return out, nil
}

func sortedDims(m map[evidence.Dimension]workflow.DimensionSummary) []evidence.Dimension {
	var out []evidence.Dimension
	for _, d := range wireless.Dimensions() {
		if _, ok := m[d]; ok {
			out = append(out, d)
		}
	}
	return out
}
