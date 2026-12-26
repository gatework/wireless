package workflow_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/ops"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

type interruptedJournal struct {
	ac             *controller
	failed         bool
	savesAtFailure int
}

func (j *interruptedJournal) Write(_ context.Context, rec apply.Record) error {
	if rec.Status == apply.StatusVerified && !j.failed {
		j.failed = true
		j.savesAtFailure = j.ac.saves
		return errors.New("synthetic final record write failure")
	}
	return nil
}

func TestStationSaveAndGrantBeforeDependentKick(t *testing.T) {
	t.Parallel()
	for _, revoke := range []bool{false, true} {
		ds := acs(1)
		m := wireless.MAC{2, 0, 0, 0, 0, 1}
		v := h3c.New(h3c.Options{})
		plans, err := action.Batch(change.Meta{ID: "safety", Created: t0}, action.KindBlock, m, ds, func(device.Device) bool { return true }, v)
		if err != nil {
			t.Fatal(err)
		}
		ac := newController(t)
		fault := &interruptedJournal{ac: ac}
		d := &dialer{acs: map[netip.Addr]*controller{ds[0].Mgmt: ac}}
		checks := 0
		req := workflow.ApplyRequest{
			Plans: plans, Dialer: d, Renderer: v, Save: true,
			Authorize: func(device.Device) error {
				checks++
				if revoke && checks > 1 {
					return ops.ErrUnauthorized
				}
				return nil
			},
			Journal: func(*change.Plan[action.State]) apply.Journal {
				if revoke {
					return &journal{}
				}
				return fault
			},
		}
		out, err := workflow.Apply(t.Context(), req)
		if d.opens != 1 || len(out) == 0 {
			t.Fatalf("unexpected dependent session, revoked=%t opens=%d outcomes=%+v, err=%v", revoke, d.opens, out, err)
		}
		if revoke {
			if !errors.Is(err, ops.ErrUnauthorized) || ac.saves != 1 || checks != 2 {
				t.Fatalf("revoked grant: %v %d saves, %d checks", err, ac.saves, checks)
			}
			continue
		}
		// The released SDK writes the verified record before Save. The
		// next SDK finalizes it after journaling Save separately. Neither
		// may issue further commands after the fault or claim success.
		if !fault.failed || out[0].Succeeded() || !out[0].Record.Sent() ||
			ac.saves != fault.savesAtFailure || ac.saves > 1 || out[0].Saved != (ac.saves == 1) {
			t.Fatalf("unconfirmed save: %+v, saves=%d at failure, %d after", out, fault.savesAtFailure, ac.saves)
		}
	}
}
