package workflow

import (
	"context"

	"golang.org/x/sync/errgroup"

	"github.com/gatework/netops/v2/capture"

	"github.com/gatework/wireless"
)

// Decode turns captures into snapshots with at most workers decoders at a
// time and indexes them in the captures' order. Decoding is CPU-bound and
// independent per controller.
func Decode(ctx context.Context, v Vendor, captures []capture.Capture, workers int) (*wireless.Index, error) {
	g, workCtx := errgroup.WithContext(ctx)
	g.SetLimit(max(1, min(workers, 64)))
	snapshots := make([]*wireless.Snapshot, len(captures))
	for i, c := range captures {
		if workCtx.Err() != nil {
			break
		}
		g.Go(func() error {
			// SetLimit may have blocked admission while another task failed.
			if err := workCtx.Err(); err != nil {
				return err
			}
			snapshot, err := v.DecodeContext(workCtx, c)
			if err != nil {
				return err
			}
			snapshots[i] = snapshot
			return workCtx.Err()
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	// Wait cancels workCtx on success as well. Only the parent can tell us
	// whether the caller still wants the result.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ix := wireless.NewIndex(snapshots...)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ix, nil
}
