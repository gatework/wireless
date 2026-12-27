package workflow

import (
	"context"
	"slices"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/wireless/action"
)

func (r ApplyRequest) skipDependent(ctx context.Context, p *change.Plan[action.State]) (ops.Outcome, error) {
	a, err := apply.Begin(ctx, apply.Request[action.State]{Plan: p, Mode: apply.ModeExecute, Journal: r.Journal(p), Now: r.Now})
	if err != nil {
		return ops.Outcome{}, err
	}
	denied := failure.New(failure.CodeUnconfirmed, "workflow: dependency failed")
	rec, err := a.Finalize(ctx, apply.StagePrecheck, denied, nil)
	if !rec.Unconfirmed && !slices.Contains(failure.Classify(err), failure.CodeStorage) {
		err = nil
	}
	return ops.Outcome{Plan: p.Meta().ID, Device: p.Target(), Record: rec, Codes: []failure.Code{failure.CodeUnconfirmed}}, err
}
