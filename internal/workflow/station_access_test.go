package workflow_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

type revokingJournal struct{ revoked bool }

func (j *revokingJournal) Write(_ context.Context, rec apply.Record) error {
	if rec.Status == apply.StatusPlanned {
		j.revoked = true
	}
	return nil
}

func TestStationGrantWithdrawnAfterPlannedRecord(t *testing.T) {
	t.Parallel()
	ds := acs(1)
	v := h3c.New(h3c.Options{})
	plans, err := action.Batch(change.Meta{ID: "withdraw", Created: t0}, action.KindBlock, wireless.MAC{2, 0, 0, 0, 0, 1}, ds, nil, v)
	if err != nil {
		t.Fatal(err)
	}
	for _, listed := range []bool{false, true} {
		for _, recheck := range []bool{false, true} {
			ac := newController(t)
			if listed {
				ac.blacklist = []string{"0200-0000-0001"}
			}
			d := &dialer{acs: map[netip.Addr]*controller{ds[0].Mgmt: ac}}
			j := &revokingJournal{}
			req := workflow.ApplyRequest{
				Leases: stationLeases(t), Holder: lease.Holder{Tool: "wireless", Actor: "ops"},
				Plans: plans, Dialer: d, Renderer: v, Recheck: recheck,
				Authorize: func(device.Device) error {
					if j.revoked {
						return ops.ErrUnauthorized
					}
					return nil
				},
				Journal: func(*change.Plan[action.State]) apply.Journal { return j },
			}
			out, err := workflow.Apply(t.Context(), req)
			if err != nil || !j.revoked || d.opens != 0 || len(out) != 1 || out[0].Succeeded() ||
				out[0].Record.Sent() || out[0].Record.Stage != apply.StageOpen || len(ac.writes) != 0 {
				t.Fatalf("listed=%t recheck=%t opened=%d outcomes=%+v err=%v", listed, recheck, d.opens, out, err)
			}
		}
	}
}

func TestStationCheckHonorsCancellationDuringGrant(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := workflow.CheckStationAccess(ctx, acs(1)[0], func(device.Device) error {
		cancel()
		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("grant outlived caller: %v", err)
	}
}
