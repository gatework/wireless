//go:build !netops_next

package action_test

import (
	"testing"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/wireless/action"
)

func runPlan(t *testing.T, p *change.Plan[action.State], s *session) apply.Record {
	t.Helper()
	rec, _ := apply.Run(t.Context(), apply.Request[action.State]{Mode: apply.ModeExecute, Plan: p, Session: s, Journal: &journal{}})
	return rec
}
