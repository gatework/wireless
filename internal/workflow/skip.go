//go:build !netops_next

package workflow

import (
	"context"
	"time"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	"github.com/gatework/wireless/action"
)

func (r ApplyRequest) skipDependent(ctx context.Context, p *change.Plan[action.State]) (ops.Outcome, error) {
	digest, err := p.Digest()
	if err != nil {
		return ops.Outcome{}, err
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	at := now().UTC()
	// Finalize persists an unconfirmed record and clears the flag only
	// after writing the journal. No device session was opened for this step.
	rec := apply.Record{
		Schema: apply.SchemaVersion,
		Identity: apply.Identity{
			Device: p.Target(), PlanID: p.Meta().ID, PlanDigest: digest, Baseline: p.Baseline(),
		},
		Mode: apply.ModeExecute, Status: apply.StatusFailed, Stage: apply.StagePrecheck,
		Failure: failure.CodeUnconfirmed, Started: at, Finished: at, Unconfirmed: true,
	}
	rec, err = apply.Finalize(ctx, r.Journal(p), rec, nil)
	return ops.Outcome{Plan: p.Meta().ID, Device: p.Target(), Record: rec, Codes: []failure.Code{failure.CodeUnconfirmed}}, err
}
