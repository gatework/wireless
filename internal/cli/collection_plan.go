package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/batch"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

// The former refresh --all meant force. Never let it widen a caller's
// existing --select. Reject ambiguous requests before inventory resolution.
func (a *app) checkCollectionScope(all, preview bool) error {
	if all && len(a.controllers) > 0 {
		return fmt.Errorf("%w: %s", ncli.ErrUsage, msgAmbiguousCollection)
	}
	if !preview && !all && len(a.controllers) == 0 {
		return fmt.Errorf("%w: %s", ncli.ErrUsage, msgChooseControllers)
	}
	return nil
}

type collectionFlags struct {
	all      bool
	names    []string
	parallel int
}

func (f *collectionFlags) bind(cmd *cobra.Command) {
	ncli.KindFlag(cmd)
	fs := cmd.Flags()
	fs.BoolVar(&f.all, "all", false, flagAllControllers)
	fs.StringArrayVar(&f.names, "dimension", nil, flagDimension)
	var dims []string
	for _, dim := range wireless.Dimensions() {
		dims = append(dims, string(dim))
	}
	ncli.SetChoices(fs.Lookup("dimension"), dims...)
	fs.IntVar(&f.parallel, "parallel", 0, flagParallel)
}

func (f *collectionFlags) resolve(a *app, cmd *cobra.Command, preview bool) ([]evidence.Dimension, error) {
	if err := a.checkCollectionScope(f.all, preview); err != nil {
		return nil, err
	}
	if a.snapshot != "" {
		return nil, fmt.Errorf("%w: %s", ncli.ErrUsage, msgSnapshotCollection)
	}
	kind, err := ncli.CollectionKind(cmd)
	if err != nil {
		return nil, err
	}
	switch kind {
	case "runtime":
		return slices.DeleteFunc(wireless.Dimensions(), func(d evidence.Dimension) bool { return d == wireless.DimensionConfiguration }), nil
	case "running-config":
		return []evidence.Dimension{wireless.DimensionConfiguration}, nil
	case "both":
		return wireless.Dimensions(), nil
	}
	return parseDimensions(f.names)
}

func collectionKind(dims []evidence.Dimension) string {
	switch {
	case len(dims) == 0:
		return "both"
	case !slices.Contains(dims, wireless.DimensionConfiguration):
		return "runtime"
	case len(dims) == 1:
		return "running-config"
	default:
		return "both"
	}
}

// Build exactly the same ordered plan for preview and execution. A preview
// cannot resolve dynamic inventory, open credentials or promise a cache hit.
func (a *app) collectionPlan(ctx context.Context, cfg *bootstrap.Config, dims []evidence.Dimension, parallel int, maxAge time.Duration, preview bool) (collectPreview, error) {
	if parallel < 0 || parallel > batch.MaxWorkers {
		return collectPreview{}, fmt.Errorf("%w: --parallel 必须在 1 到 %d 之间", ncli.ErrUsage, batch.MaxWorkers)
	}
	targets, err := a.targets(ctx, cfg)
	if preview && errors.Is(err, bootstrap.ErrNoTargets) {
		targets = []device.Device{}
	} else if err != nil {
		return collectPreview{}, err
	}
	if !preview {
		if err := collection.ValidateTargets(ctx, targets); err != nil {
			return collectPreview{}, err
		}
	}
	if len(dims) == 0 {
		dims = wireless.Dimensions()
	}
	kind := collectionKind(dims)
	a.collectionPolicy = nil
	if cfg.Environment != nil && cfg.Environment.Paths.Dir != "" {
		policy, err := cfg.Environment.ResolveCollection("wireless", parallel)
		if err != nil {
			return collectPreview{}, err
		}
		maxAge = policy.ReuseAge(maxAge, kind != "running-config", kind != "runtime")
		for _, dim := range dims {
			if ttl := cfg.Cache.TTL[dim]; ttl > 0 {
				maxAge = min(maxAge, ttl)
			}
		}
		policy.Limit(operator.LimitParallel(ctx, policy.Parallel, policy.ModuleParallel), "caller")
		policy.Limit(len(targets), "targets")
		parallel = policy.Parallel
		a.collectionPolicy = &policy
	} else {
		if parallel == 0 {
			parallel = cfg.Parallel
		}
		parallel = operator.LimitParallel(ctx, parallel, cfg.Parallel)
	}
	plan := workflow.CollectionPlan{Requested: dims, Parallel: min(parallel, len(targets)), MaxAge: maxAge.String(), Scope: "controller"}
	return collectPreview{Kind: kind, maxAge: maxAge, Concurrency: a.collectionPolicy, Targets: targets, DynamicPending: preview && cfg.DynamicInventory(), Plan: plan}, nil
}
