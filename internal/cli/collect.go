package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/ops"

	"github.com/gatework/wireless"

	"github.com/gatework/wireless/internal/workflow"
)

// errIncomplete marks a run whose evidence is partial; it exits 1.
var errIncomplete = errors.New("cli: incomplete")

func (a *app) collectCommand() *cobra.Command {
	var dims []string
	cmd := &cobra.Command{
		Use: "collect", Short: shortCollect, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			selected, err := parseDimensions(dims)
			if err != nil {
				return err
			}
			if !a.quiet {
				fmt.Fprintln(a.env.Stderr, "正在读取无线控制器清单…")
			}
			res, err := a.collect(cmd.Context(), selected, false, ops.Notify{})
			if cmd.Context().Err() != nil {
				return cmd.Context().Err()
			}
			if err != nil && len(res.Summary.Devices) == 0 {
				return err
			}
			if a.json {
				if err := a.emitJSON(struct {
					workflow.Collected
					Path string `json:"path"`
				}{res, a.cfg.CollectionDir()}); err != nil {
					return err
				}
			} else if err := a.renderCollection(res, selected); err != nil {
				return err
			}

			if err != nil || res.Summary.Interrupted || res.Summary.Counts[batch.StateSucceeded] != res.Summary.Requested {
				return errIncomplete
			}
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&dims, "dimension", nil, flagDimension)
	return cmd
}

// collect refreshes dims on the selected controllers. Progress goes to
// stderr unless quiet. Watch can also publish collection failure events.
func (a *app) collect(ctx context.Context, dims []evidence.Dimension, quiet bool, notify ops.Notify) (workflow.Collected, error) {
	cfg, err := a.config(ctx)
	if err != nil {
		return workflow.Collected{}, err
	}
	caps, f, err := a.acquire(ctx, cfg, dims, quiet, notify)
	if err != nil {
		return workflow.Collected{}, err
	}
	return workflow.SummarizeCollection(cfg.Vendor(), dims, caps, f), nil
}

func parseDimensions(names []string) ([]evidence.Dimension, error) {
	known := wireless.Dimensions()
	out := make([]evidence.Dimension, 0, len(names))
	for _, n := range names {
		d := evidence.Dimension(n)
		if !slices.Contains(known, d) {
			return nil, fmt.Errorf("cli: unknown dimension %q", n)
		}
		out = append(out, d)
	}
	return out, nil
}
