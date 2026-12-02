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

	"github.com/gatework/netops/batch"
	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/capture"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/term"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

// errIncomplete marks a run whose evidence is partial; it exits 1.
var errIncomplete = errors.New("cli: incomplete")

func (a *app) collectCommand() *cobra.Command {
	var dims []string
	var maxAge time.Duration
	var parallel int
	var quiet bool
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
			res, err := a.collect(cmd.Context(), selected, parallel, quiet, maxAge, ops.Notify{})
			if err != nil && len(res.Summary.Devices) == 0 {
				return err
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
			}
			if err != nil || res.Summary.Interrupted || res.Summary.Counts[batch.StateSucceeded] != res.Summary.Requested {
				return errIncomplete
			}
			return nil
		},
	}
	ncli.CollectionFlags(cmd.Flags(), nil, &maxAge)
	cmd.Flags().StringArrayVar(&dims, "dimension", nil, flagDimension)
	cmd.Flags().BoolVar(&quiet, "quiet", false, "隐藏采集进度及成功摘要")
	cmd.Flags().IntVar(&parallel, "parallel", 0, flagParallel)
	return cmd
}

// Watch always collects a new round.
func (a *app) collectNotify(ctx context.Context, dims []evidence.Dimension, parallel int, quiet bool, n ops.Notify) (workflow.Collected, error) {
	return a.collect(ctx, dims, parallel, quiet, 0, n)
}

func (a *app) collect(ctx context.Context, dims []evidence.Dimension, parallel int, quiet bool, maxAge time.Duration, n ops.Notify) (workflow.Collected, error) {
	cfg, err := a.config(ctx)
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
	if err != nil && !(maxAge > 0 && errors.Is(err, bootstrap.ErrCredentials)) {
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
	res, err := workflow.Collect(ctx, workflow.CollectRequest{
		Targets: targets, Dimensions: dims, Vendor: cfg.Vendor(), Dialer: dialer,
		MaxAge: maxAge, OnPlan: onPlan, Store: st, Sightings: cfg.Sightings(), Workers: parallel, Events: events, Now: a.env.Now, Notify: n,
	})
	if progress != nil {
		progress.Close()
		err = errors.Join(err, progress.Err())
	}
	return res, err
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
