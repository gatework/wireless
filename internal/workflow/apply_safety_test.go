package workflow_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/ops"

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
		digest, err := stationProcedure()
		if err != nil {
			t.Fatal(err)
		}
		req := workflow.ApplyRequest{
			Leases: stationLeases(t), Holder: lease.Holder{Tool: "wireless", Actor: "ops"},
			SaveProcedures: map[string]evidence.Digest{ds[0].ID: digest},
			Plans:          plans, Dialer: d, Renderer: v, Save: true,
			Authorize: func(device.Device) error {
				checks++
				if revoke && ac.saves > 0 {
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
			if !errors.Is(err, ops.ErrUnauthorized) || ac.saves != 1 || checks < 2 {
				t.Fatalf("revoked grant: %v %d saves, %d checks", err, ac.saves, checks)
			}
			continue
		}
		// An interrupted final record cannot authorize the next action.
		if !fault.failed || out[0].Succeeded() || !out[0].Record.Sent() ||
			ac.saves != fault.savesAtFailure || ac.saves > 1 || out[0].Saved {
			t.Fatalf("unconfirmed save: %+v, saves=%d at failure, %d after", out, fault.savesAtFailure, ac.saves)
		}
	}
}

func TestStationLinkedKickRechecksIdentity(t *testing.T) {
	t.Parallel()
	ds := acs(1)
	m := wireless.MAC{2, 0, 0, 0, 0, 1}
	v := h3c.New(h3c.Options{})
	batch := func(mac wireless.MAC, controllers []device.Device) []*change.Plan[action.State] {
		t.Helper()
		plans, err := action.Batch(change.Meta{ID: "linked", Created: t0}, action.KindBlock, mac, controllers, func(device.Device) bool { return true }, v)
		if err != nil {
			t.Fatal(err)
		}
		return plans
	}
	plans := batch(m, ds)
	other := ds[0].Clone()
	other.ID = "new-id"
	if action.LinkedKick(plans[0], batch(m, []device.Device{other})[1]) ||
		action.LinkedKick(plans[0], batch(wireless.MAC{2, 0, 0, 0, 0, 2}, ds)[1]) {
		t.Fatal("linked an unreviewed identity")
	}
	digest, err := stationProcedure()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		fault, response string
		opens           int
	}{
		{"", "Total number of clients: 0", 2},
		{"", "MAC address : 0200-0000-0002\nOnline time : 2hours", 2},
		{"rejected save", "MAC address : 0200-0000-0001\nOnline time : 2hours", 1},
	} {
		ac := newController(t)
		ac.kickRead = tc.response
		d := &stationFaultPort{dialer: &dialer{acs: map[netip.Addr]*controller{ds[0].Mgmt: ac}}, fault: tc.fault}
		req := workflow.ApplyRequest{
			Leases: stationLeases(t), Holder: lease.Holder{Tool: "wireless", Actor: "ops"},
			SaveProcedures: map[string]evidence.Digest{ds[0].ID: digest}, Plans: plans, Dialer: d, Renderer: v, Save: true,
			Authorize: func(device.Device) error { return nil }, Journal: func(*change.Plan[action.State]) apply.Journal { return &journal{} },
		}
		out, err := workflow.Apply(t.Context(), req)
		if err != nil || len(out) != 2 || out[0].Succeeded() || out[1].Record.Sent() || d.opens != tc.opens || len(ac.writes) != 3 {
			t.Fatalf("unsafe dependent write for %+v: %+v %v", tc, out, err)
		}
	}
}
