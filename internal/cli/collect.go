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
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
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
	var flags collectionFlags
	var output string
	var maxAge time.Duration
	var quiet, dryRun bool
	cmd := &cobra.Command{
		Use: "collect", Short: shortCollect, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := ncli.ValidateCollection(true, maxAge); err != nil {
				return err
			}
			selected, err := flags.resolve(a, cmd, dryRun)
			if err != nil {
				return err
			}
			if !cmd.Flags().Changed("max-age") && !a.live && operator.DeviceAuthorization(cmd.Context()) == nil {
				cfg, err := a.loadConfig(cmd.Context(), bootstrap.Options{Reuse: true, Offline: dryRun, Current: dryRun})
				if err != nil {
					return err
				}
				// Individual dimension limits come from the controller policy.
				// A short client TTL must not shorten the configuration TTL.
				maxAge = cfg.Environment.AutomaticAge(false, false)
			}
			if dryRun {
				return a.previewCollect(cmd.Context(), selected, flags.parallel, maxAge)
			}
			res, err := a.collectSelected(cmd.Context(), selected, flags.parallel, quiet, maxAge, output)
			return a.finishCollect(res, err, selected, quiet)
		},
	}
	ncli.CollectionFlags(cmd.Flags(), nil, &maxAge)
	flags.bind(cmd)
	cmd.Flags().BoolVar(&quiet, "quiet", false, "隐藏采集进度及成功摘要")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, flagCollectPreview)
	ncli.SetPreviewSchema(cmd, resultSchema("collect.preview"))
	cmd.Flags().StringVarP(&output, "output", "o", "", flagCollectOutput)

	return cmd
}

func (a *app) finishCollect(res workflow.Collected, err error, selected []evidence.Dimension, quiet bool) error {
	if err != nil && len(res.Summary.Devices) == 0 {
		return err
	}
	effective := effectiveCollection(res)
	a.checkReceipts(effective.Receipts)
	if slices.Contains(failure.Classify(err), failure.CodeStorage) {
		_ = term.Printf(a.env.Stderr, msgCollectionStorage)
	}
	if a.json {
		if err := a.emitJSON(collectResult{Collected: res, Kind: collectionKind(res.Plan.Requested), Concurrency: a.collectionPolicy}); err != nil {
			return err
		}
	} else {
		if len(selected) == 0 {
			selected = wireless.Dimensions()
		}
		if err := writeCollectSummary(a.env.Stderr, effective, selected, quiet); err != nil {
			return err
		}
		if err := renderCollect(a, effective); err != nil {
			return err
		}
		if res.CollectionID != "" && !quiet {
			a.printf(msgPublishedBatch, res.CollectionID)
		}
		a.printCollectionPaths(res, quiet)
	}
	if err != nil || effective.Summary.Interrupted || effective.Summary.Counts[batch.StateSucceeded] != effective.Summary.Requested {
		return errIncomplete
	}
	return nil
}

type collectResult struct {
	workflow.Collected
	Kind        string                         `json:"kind"`
	Concurrency *nbootstrap.ResolvedCollection `json:"concurrency,omitempty"`
}

type collectPreview struct {
	Kind           string `json:"kind"`
	maxAge         time.Duration
	admitted       bool
	Concurrency    *nbootstrap.ResolvedCollection `json:"concurrency,omitempty"`
	Plan           workflow.CollectionPlan        `json:"plan"`
	Targets        []device.Device                `json:"targets"`
	DynamicPending bool                           `json:"dynamic_pending,omitempty"`
}

func (a *app) previewCollect(ctx context.Context, dims []evidence.Dimension, parallel int, maxAge time.Duration) error {
	cfg, err := a.loadConfig(ctx, bootstrap.Options{Offline: true, Current: true})
	if err != nil {
		return err
	}
	result, err := a.collectionPlan(ctx, cfg, dims, parallel, maxAge, true)
	if err != nil {
		return err
	}
	if a.json {
		if err := a.emitJSON(result); err != nil {
			return err
		}
	} else {
		labels := make([]string, 0, len(result.Plan.Requested))
		for _, dim := range result.Plan.Requested {
			labels = append(labels, collectLabels[dim])
		}
		a.printf(msgCollectionPlan, len(labels), strings.Join(labels, "、"), result.Plan.Parallel, result.Plan.MaxAge)
		if c := result.Concurrency; c != nil {
			a.printf(msgCollectionLimits, c.LoginTimeout, c.CommandTimeout, c.DeviceTimeout)
		}
		for _, d := range result.Targets {
			a.printf("%s\n", d.Label())
		}
		if result.DynamicPending {
			_ = term.Printf(a.env.Stderr, msgPreviewPending)
		}
	}
	if result.DynamicPending {
		return term.WithIssue(errIncomplete, term.Issue{Code: "inventory_incomplete", Reason: "dynamic_pending"})
	}
	return nil
}

func (a *app) collect(ctx context.Context, dims []evidence.Dimension, parallel int, quiet bool, maxAge time.Duration, n ops.Notify, output string) (res workflow.Collected, err error) {
	return a.collectWithPolicy(ctx, dims, parallel, quiet, maxAge, n, output, nil)
}

func (a *app) collectWithPolicy(ctx context.Context, dims []evidence.Dimension, parallel int, quiet bool, maxAge time.Duration, n ops.Notify, output string, refresh *cache.Policy) (res workflow.Collected, err error) {
	cfg, plan, err := a.prepareCollection(ctx, dims, parallel, maxAge)
	if err != nil {
		return workflow.Collected{}, err
	}
	dialer, err := cfg.Dialer(ctx)
	if err != nil {
		return workflow.Collected{}, err
	}
	if refresh == nil && maxAge > 0 && plan.Concurrency != nil {
		policy := cfg.Cache.Cache()
		policy.Mode = cache.ModeAuto
		policy.DefaultTTL = min(policy.DefaultTTL, maxAge)
		for dim, ttl := range policy.TTL {
			policy.TTL[dim] = min(ttl, maxAge)
		}
		refresh = &policy
	}
	req := workflow.CollectRequest{Dialer: dialer, Refresh: refresh, Notify: n}
	return a.executeCollection(ctx, cfg, plan, req, quiet, output)
}

func (a *app) prepareCollection(ctx context.Context, dims []evidence.Dimension, parallel int, maxAge time.Duration) (*bootstrap.Config, collectPreview, error) {
	cfg, err := a.loadConfig(ctx, bootstrap.Options{Reuse: maxAge > 0})
	if err != nil {
		return nil, collectPreview{}, err
	}
	if cfg.Cache.Mode == workflow.ModeOffline {
		return nil, collectPreview{}, bootstrap.ErrOffline
	}
	plan, err := a.collectionPlan(ctx, cfg, dims, parallel, maxAge, false)
	if err != nil {
		return nil, collectPreview{}, err
	}
	return cfg, plan, nil
}

func (p collectPreview) begin(ctx context.Context, cfg *bootstrap.Config) (context.Context, func(), error) {
	if p.admitted {
		return ctx, func() {}, ctx.Err()
	}
	if nbootstrap.IsScheduledRefresh(ctx) {
		return nbootstrap.BeginRefresh(ctx, cfg.Environment, "wireless", p.Plan.Parallel, true)
	}
	return nbootstrap.BeginCollection(ctx, cfg.Environment, "wireless", "wireless", p.Plan.Parallel)
}

func (p collectPreview) configure(req *workflow.CollectRequest) {
	req.Targets, req.Dimensions = p.Targets, p.Plan.Requested
	req.Workers, req.MaxAge = p.Plan.Parallel, p.maxAge
	if p.Concurrency != nil {
		req.Timeout = p.Concurrency.DeviceTimeout
	}
}

func (a *app) executeCollection(ctx context.Context, cfg *bootstrap.Config, plan collectPreview, req workflow.CollectRequest, quiet bool, output string) (res workflow.Collected, err error) {
	targets := plan.Targets
	ctx, finish, err := plan.begin(ctx, cfg)
	if err != nil {
		return workflow.Collected{}, err
	}
	defer finish()
	defer plan.Concurrency.Observe(ctx)
	st, err := cfg.RuntimeStore(targets)
	if err != nil {
		return workflow.Collected{}, err
	}
	if ctx, err = bootstrap.CollectionRequest(ctx, plan.Plan.Parallel, a.foregroundCollection); err != nil {
		return workflow.Collected{}, err
	}
	plan.configure(&req)
	req.Vendor, req.Store, req.Now = cfg.Vendor(), st, a.env.Now
	layout := nbootstrap.Env{App: "wireless", Home: a.env.Home, Environ: nbootstrap.Environ(a.env.Environ)}
	var export *bootstrap.CollectionExport
	if output != "" {
		export, err = bootstrap.NewCollectionExport(output, layout.EnvironmentName(cfg.Environment), a.env.Now)
		if err != nil {
			return workflow.Collected{}, err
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
	stageCaptures(&req, &spool)
	res, err = a.runCollection(ctx, req, quiet)
	res.Plan = plan.Plan
	res.Publication = "not_published"
	if export != nil {
		res.ExportStatus = "not_exported"
	}
	if writeErr := a.publishCollection(ctx, layout, cfg, collection, &spool, &res); writeErr != nil {
		res.Publication = "failed"
		if slices.Contains(res.Plan.Requested, wireless.DimensionConfiguration) {
			res.ConfigurationIndex = "failed"
		}
		err = errors.Join(err, failure.Wrap(failure.CodeStorage, "publish collection", writeErr))
		if export != nil {
			err = errors.Join(err, export.Discard())
		}
		return res, err
	}
	if res.CollectionID != "" {
		res.Publication = "published"
		for i := range res.Receipts {
			res.Receipts[i].BatchStored = true
		}
	}
	if slices.Contains(res.Plan.Requested, wireless.DimensionConfiguration) {
		res.ConfigurationIndex = res.Publication
	}
	err = errors.Join(err, projectCollection(ctx, cfg, &spool, export, len(targets), &res))
	return res, err
}

func projectCollection(ctx context.Context, cfg *bootstrap.Config, spool *environment.CaptureSpool, export *bootstrap.CollectionExport, targets int, res *workflow.Collected) (err error) {
	// The export and compatibility journal are projections. Neither can
	// invalidate or erase an already committed collection.
	derived, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if res.CollectionID != "" && slices.Contains(res.Plan.Requested, wireless.DimensionClients) {
		if projectionErr := projectSightings(derived, cfg, spool, *res); projectionErr != nil {
			res.SightingsStatus = "failed"
			err = errors.Join(err, failure.Wrap(failure.CodeStorage, "project sightings", projectionErr))
		} else {
			res.SightingsStatus = "projected"
		}
	}
	if export != nil {
		if exportErr := finishExport(derived, export, spool, targets, res); exportErr != nil {
			res.ExportStatus = "failed"
			err = errors.Join(err, failure.Wrap(failure.CodeStorage, "export collection", errors.Join(exportErr, export.Discard())))
		}
	}
	return err
}

func finishExport(ctx context.Context, export *bootstrap.CollectionExport, spool *environment.CaptureSpool, targets int, res *workflow.Collected) error {
	if len(res.Receipts) != targets {
		return errors.New("wireless: incomplete collection export")
	}
	for m, err := range spool.Members(ctx, res.Receipts, nil) {
		if err != nil {
			return err
		}
		if err := export.Write(ctx, m.Capture, m.Receipt); err != nil {
			return err
		}
	}
	res.ExportStatus = "exported"
	path, err := export.Finish(ctx, *res)
	if err == nil {
		res.Path = path
	}
	return err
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
	req.Export = func(ctx context.Context, c capture.Capture, _ cache.Receipt) error {
		if err := spool.Put(ctx, c); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return failure.Wrap(failure.CodeStorage, "stage collection", err)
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
	policy := workflow.DefaultPolicy()
	catalog := make([]collection.Capability, 0, len(known))
	for _, dim := range known {
		catalog = append(catalog, collection.Capability{ID: dim, DefaultTTL: policy.TTL[dim], SupportsLive: true})
	}
	var requested []evidence.Dimension
	for _, name := range names {
		requested = append(requested, evidence.Dimension(name))
	}
	resolved, err := collection.ResolveDimensions(catalog, requested)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ncli.ErrUsage, err)
	}
	// H3C executes in controller order, independently of the flag order.
	return slices.DeleteFunc(known, func(d evidence.Dimension) bool { return !slices.Contains(resolved, d) }), nil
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
