//go:build netops_next

package action_test

import (
	"testing"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/wireless/action"
)

func runPlan(t *testing.T, p *change.Plan[action.State], s *session) apply.Record {
	t.Helper()
	a, err := apply.Begin(t.Context(), apply.Request[action.State]{Mode: apply.ModeExecute, Plan: p, Journal: &journal{}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Execute(t.Context(), s)
	rec, _ := a.Finalize(t.Context(), apply.StageVerify, err, nil)
	return rec
}
