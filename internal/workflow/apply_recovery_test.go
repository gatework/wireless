package workflow_test

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/operator"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store"
	njournal "github.com/gatework/netops/store/journal"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/vendors/h3c"
)

type stationFaultPort struct {
	*dialer
	fault   string
	revoked atomic.Bool
}

func (d *stationFaultPort) Open(ctx context.Context, target device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	return d.dialer.Open(ctx, target, func(ctx context.Context, s ops.Session) error {
		transport, ok := s.(session)
		if !ok {
			return errors.New("unexpected synthetic session")
		}
		return fn(ctx, &stationFaultSession{session: transport, port: d})
	})
}

type stationFaultSession struct {
	session
	port  *stationFaultPort
	reads int
}

func (s *stationFaultSession) Collect(ctx context.Context, commands []string) (capture.Capture, error) {
	c, err := s.session.Collect(ctx, commands)
	s.reads++
	if s.port.fault == "revoke after precheck" && s.reads == 1 || s.port.fault == "revoke before save" && s.reads == 2 {
		s.port.revoked.Store(true)
	}
	return c, err
}

func (s *stationFaultSession) Preflight(_ context.Context, commands []change.Command, checkpoint string, save bool) error {
	if s.port.fault == "vendor denied save" && len(commands) == 3 && checkpoint == "" && save {
		return errors.New("synthetic preflight denial")
	}
	return nil
}

func (s *stationFaultSession) Write(ctx context.Context, cmd change.Command) error {
	if s.port.fault == "pending system view" && cmd.Text == "system-view" {
		return errors.New("synthetic interrupted command")
	}
	err := s.session.Write(ctx, cmd)
	if s.port.fault == "revoke after view" && cmd.Text == "system-view" {
		s.port.revoked.Store(true)
	}
	return err
}

func (s *stationFaultSession) Save(ctx context.Context) error {
	if s.port.fault == "rejected save" {
		return errors.New("synthetic save failure")
	}
	return s.session.Save(ctx)
}

type stationExecution struct {
	port    *stationFaultPort
	ac      *controller
	st      *store.Store
	attempt *njournal.Attempt
	review  *bootstrap.StationReview
	report  bootstrap.AttemptReport
}

func executeStationFault(t *testing.T, fault string, save bool) stationExecution {
	t.Helper()
	root := t.TempDir()
	ctx := t.Context()
	ds := acs(1)
	m := wireless.MAC{2, 0, 0, 0, 0, 1}
	v := h3c.New(h3c.Options{})
	plans, err := action.Batch(change.Meta{ID: "recovery", Created: t0}, action.KindBlock, m, ds, nil, v)
	if err != nil {
		t.Fatal(err)
	}
	id, err := bootstrap.SavePlans(ctx, root, plans, save, bootstrap.StationSelection{})
	if err != nil {
		t.Fatal(err)
	}
	review, err := bootstrap.LoadPlans(ctx, root, id, v)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		t.Fatal(err)
	}
	at, err := njournal.StartAttempt(ctx, root, id)
	if err != nil {
		t.Fatal(err)
	}
	if closer, ok := any(at).(io.Closer); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	ac := newController(t)
	port := &stationFaultPort{dialer: &dialer{acs: map[netip.Addr]*controller{ds[0].Mgmt: ac}}, fault: fault}
	ctx = operator.Operation{}.WithDeviceAuthorization(ctx, func(string, device.Device) bool { return !port.revoked.Load() })
	report, err := bootstrap.ExecuteStations(ctx, st, at, review, v, port, nil, nil, "ops")
	if err != nil || len(report.Outcomes) != 1 {
		t.Fatalf("execution %v: %+v", err, report)
	}
	return stationExecution{port, ac, st, at, review, report}
}

func TestStationRevocationDuringSession(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		fault  string
		writes int
	}{
		{"vendor denied save", 0},
		{"revoke after precheck", 0},
		{"revoke after view", 1},
		{"revoke before save", 3},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			t.Parallel()
			x := executeStationFault(t, tc.fault, true)
			o := x.report.Outcomes[0]
			if x.ac.saves != 0 || o.Succeeded() || len(x.ac.writes) != tc.writes || o.Record.Sent() != (tc.writes > 0) {
				t.Fatalf("writes=%v saves=%d outcome=%+v", x.ac.writes, x.ac.saves, o)
			}
		})
	}
}

func TestStationVerificationRequiresExecutionEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		fault string
		save  bool
		want  string
	}{
		{"pending system view", false, "unconfirmed"},
		{"missing observation", false, "unconfirmed"},
		{"lost summary", true, "save_unconfirmed"},
		{"rejected save", true, "save_unconfirmed"},
		{"complete", true, "verified"},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			t.Parallel()
			x := executeStationFault(t, tc.fault, tc.save)
			switch tc.fault {
			case "pending system view":
				if len(x.ac.writes) != 0 || !x.report.Outcomes[0].Record.Sent() {
					t.Fatal("expected an interrupted first command")
				}
				// A different administrator lists the station later.
				x.ac.blacklist = []string{"0200-0000-0001"}
			case "missing observation":
				if err := x.st.Remove(filepath.Join("wireless", x.attempt.ID, "after")); err != nil {
					t.Fatal(err)
				}
			case "lost summary":
				if err := x.st.Remove(filepath.Join("wireless", x.attempt.ID, "report.json")); err != nil {
					t.Fatal(err)
				}
			}
			prior, err := bootstrap.ReadAttempt(t.Context(), x.st, x.attempt, x.review)
			if err != nil || prior.Outcomes[0].Succeeded() != (tc.want == "verified") {
				t.Fatalf("stored outcome=%+v err=%v", prior.Outcomes, err)
			}
			writes, saves := len(x.ac.writes), x.ac.saves
			proofs, ok, err := bootstrap.VerifyAttempt(t.Context(), x.st, x.attempt, x.review, h3c.New(h3c.Options{}), x.port)
			if err != nil || len(proofs) != 1 || proofs[0].Status != tc.want || ok != (tc.want == "verified") ||
				len(x.ac.writes) != writes || x.ac.saves != saves {
				t.Fatalf("verify=%+v ok=%t err=%v writes=%v saves=%d", proofs, ok, err, x.ac.writes, x.ac.saves)
			}
		})
	}
}

func TestStationReplayWithLostReadback(t *testing.T) {
	t.Parallel()
	x := executeStationFault(t, "complete", true)
	if err := x.st.Remove(filepath.Join("wireless", x.attempt.ID, "after")); err != nil {
		t.Fatal(err)
	}
	prior, err := bootstrap.ReadAttempt(t.Context(), x.st, x.attempt, x.review)
	if err != nil {
		t.Fatal(err)
	}
	if prior.Outcomes[0].Succeeded() {
		t.Error("missing readback still shown as a confirmed success")
	}
	next, err := njournal.StartAttempt(t.Context(), x.st.Root(), x.attempt.Plan)
	if err != nil {
		t.Fatal(err)
	}
	if closer, ok := any(next).(io.Closer); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	sessions := x.port.opens
	repeat, err := bootstrap.ExecuteStations(t.Context(), x.st, next, x.review, h3c.New(h3c.Options{}), x.port, nil, nil, "ops")
	if !errors.Is(err, bootstrap.ErrStationPending) || x.port.opens != sessions || repeat.Previous != x.attempt.ID {
		t.Fatalf("missing readback admitted replay, err=%v sessions=%d prior=%s", err, x.port.opens-sessions, repeat.Previous)
	}
}
