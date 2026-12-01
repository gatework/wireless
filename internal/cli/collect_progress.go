package cli

import (
	"context"
	"slices"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/term"
)

func (a *app) batchProgress(ctx context.Context) *term.BatchProgress {
	return term.NewBatchProgress(ctx, a.env.Stderr, slices.Contains(a.env.Environ, "TERM=dumb"))
}

func captureEvents(p *term.BatchProgress) batch.Events[capture.Capture] {
	return batch.Events[capture.Capture]{
		Started:  func(d device.Device) { p.Start(d.Mgmt) },
		Finished: func(r batch.Result[capture.Capture]) { p.Finish(r.Device.Mgmt, r.State == batch.StateSucceeded) },
	}
}
