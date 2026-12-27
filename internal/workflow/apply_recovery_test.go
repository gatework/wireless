package workflow_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/governance"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	njournal "github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/vendors/h3c"
)

type stationFaultPort struct {
	*dialer
	fault   string
	revoked atomic.Bool
	reads   atomic.Int32
}

func (d *stationFaultPort) Open(ctx context.Context, target device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	return d.dialer.Open(ctx, target, func(ctx context.Context, s ops.Session) error {
		transport, ok := s.(session)
		if !ok {
			return errors.New("unexpected synthetic session")
		}
		if d.fault == "revoke on open" {
			d.revoked.Store(true)
		}
		return fn(ctx, &stationFaultSession{session: transport, port: d})
	})
}

type stationFaultSession struct {
	session
	port  *stationFaultPort
	reads int
}

func (s *stationFaultSession) Identity() cache.IdentityStatus {
	switch s.port.fault {
	case "identity mismatch":
		return cache.IdentityMismatch
	case "identity changed":
		if s.reads > 1 {
			return cache.IdentityMismatch
		}
		return cache.IdentityMatched
	case "identity unavailable":
		return cache.IdentityUnavailable
	}
	return cache.IdentityMatched
}

func (s *stationFaultSession) Collect(ctx context.Context, commands []string, b *budget.Budget) (capture.Capture, error) {
	s.port.reads.Add(1)
	c, err := s.session.Collect(ctx, commands, b)
	s.reads++
	if s.port.fault == "wrong precheck" && s.reads == 1 || s.port.fault == "wrong readback" && s.reads == 2 {
		for i := range c.Outputs {
			c.Outputs[i].Identity = cache.IdentityMismatch
		}
	}
	if s.port.fault == "wrong capture key" && s.reads == 1 {
		c.DeviceKey = "unrelated-controller"
	}
	if s.port.fault == "wrong capture host" && s.reads == 2 {
		c.Host = netip.MustParseAddr("192.0.2.253")
	}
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
	if s.port.fault == "revoke after view" && cmd.Text == "system-view" ||
		s.port.fault == "revoke after writes" && cmd.Text == "return" {
		s.port.revoked.Store(true)
	}
	return err
}

func (s *stationFaultSession) SaveReviewed(ctx context.Context, approved evidence.Digest, beforeSend func(context.Context) error) (ops.SaveReceipt, error) {
	if err := s.CheckSave(ctx, approved); err != nil {
		return ops.SaveReceipt{}, err
	}
	if err := beforeSend(ctx); err != nil {
		return ops.SaveReceipt{}, err
	}
	if s.port.fault == "rejected save" {
		return ops.SaveReceipt{Attempted: true, Sent: true}, errors.New("synthetic save failure")
	}
	receipt, err := s.Save(ctx)
	receipt.StartupVerified = s.port.fault == "startup verified"
	return receipt, err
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
	return executeStationBatch(t, fault, save, 1)
}

func executeStationBatch(t *testing.T, fault string, save bool, count int) stationExecution {
	t.Helper()
	root := t.TempDir()
	ctx := t.Context()
	ds := acs(count)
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
	t.Cleanup(func() { _ = at.Close() })
	ac := newController(t)
	port := &stationFaultPort{dialer: &dialer{acs: map[netip.Addr]*controller{ds[0].Mgmt: ac}}, fault: fault}
	for _, d := range ds[1:] {
		port.acs[d.Mgmt] = newController(t)
	}
	ctx = operator.Operation{}.WithDeviceAuthorization(ctx, func(string, device.Device) bool { return !port.revoked.Load() })
	report, err := bootstrap.ExecuteStations(ctx, st, at, review, v, port, nil, stationLeases(t), "ops", governance.Policy{})
	if err != nil || len(report.Outcomes) != count {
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
		{"identity mismatch", 0},
		{"identity changed", 3},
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

func TestStationGrantRequiredForEachProbe(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		fault  string
		reads  int32
		writes int
	}{
		{"revoke on open", 0, 0},
		{"revoke after writes", 1, 3},
	} {
		x := executeStationFault(t, tc.fault, true)
		o := x.report.Outcomes[0]
		if x.port.reads.Load() != tc.reads || len(x.ac.writes) != tc.writes || x.ac.saves != 0 ||
			o.Succeeded() || o.Record.Sent() != (tc.writes > 0) || !slices.Contains(o.Codes, failure.CodeRejected) {
			t.Errorf("%s: reads=%d writes=%d saves=%d outcome=%+v", tc.fault, x.port.reads.Load(), len(x.ac.writes), x.ac.saves, o)
		}
	}
}

func TestStationVerificationGrantWithdrawnDuringLogin(t *testing.T) {
	t.Parallel()
	x := executeStationFault(t, "complete", false)
	x.port.fault = "revoke on open"
	reads := x.port.reads.Load()
	ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return !x.port.revoked.Load() })
	proofs, ok, err := bootstrap.VerifyAttempt(ctx, x.st, x.attempt, x.review, h3c.New(h3c.Options{}), x.port)
	if !errors.Is(err, ops.ErrUnauthorized) || ok || len(proofs) != 0 || x.port.reads.Load() != reads {
		t.Fatalf("verification after withdrawal: reads=%d proofs=%+v ok=%t err=%v", x.port.reads.Load()-reads, proofs, ok, err)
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
		{"lost summary", true, "startup_unverified"},
		{"rejected save", true, "save_unconfirmed"},
		{"complete", true, "startup_unverified"},
		{"startup verified", true, "verified"},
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
			if tc.want == "startup_unverified" {
				r := prior.Outcomes[0].SaveReceipt
				if r == nil || !r.Confirmed || !r.Sent || r.Uncertain || r.StartupVerified || prior.Outcomes[0].Saved {
					t.Fatalf("save receipt %+v", r)
				}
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
	t.Cleanup(func() { _ = next.Close() })
	sessions := x.port.opens
	ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return true })
	repeat, err := bootstrap.ExecuteStations(ctx, x.st, next, x.review, h3c.New(h3c.Options{}), x.port, nil, stationLeases(t), "ops", governance.Policy{})
	if !errors.Is(err, bootstrap.ErrStationPending) || x.port.opens != sessions || repeat.Previous != x.attempt.ID {
		t.Fatalf("missing readback admitted replay, err=%v sessions=%d prior=%s", err, x.port.opens-sessions, repeat.Previous)
	}
}

type conflictingStationSession struct{ ops.Session }

func (conflictingStationSession) Identity() cache.IdentityStatus { return cache.IdentityMismatch }

type conflictingStationPort struct{ ops.Dialer }

func (p conflictingStationPort) Open(ctx context.Context, d device.Device, f func(context.Context, ops.Session) error) (error, error) {
	return p.Dialer.Open(ctx, d, func(ctx context.Context, s ops.Session) error {
		return f(ctx, conflictingStationSession{s})
	})
}

func TestStationReadbackRejectsControllerMismatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		fault  string
		writes int
	}{
		{"wrong precheck", 0},
		{"wrong readback", 3},
		{"wrong capture key", 0},
		{"wrong capture host", 3},
	} {
		x := executeStationFault(t, tc.fault, true)
		o := x.report.Outcomes[0]
		saved, err := bootstrap.ReadAttempt(t.Context(), x.st, x.attempt, x.review)
		if err != nil {
			t.Fatal(err)
		}
		pair := saved.Readbacks[o.Plan]
		if x.ac.saves != 0 || len(x.ac.writes) != tc.writes || o.Succeeded() || pair.After != nil ||
			(pair.Before != nil) != (tc.writes > 0) || !slices.Contains(o.Codes, failure.CodeDrifted) {
			t.Errorf("%s: writes=%v saves=%d evidence=%+v codes=%v", tc.fault, x.ac.writes, x.ac.saves, pair, o.Codes)
		}
	}
	x := executeStationFault(t, "complete", false)
	ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return true })
	for _, tc := range []struct {
		port  ops.Dialer
		fault string
	}{
		{conflictingStationPort{x.port}, "complete"},
		{x.port, "wrong capture key"},
	} {
		x.port.fault = tc.fault
		proofs, ok, err := bootstrap.VerifyAttempt(ctx, x.st, x.attempt, x.review, h3c.New(h3c.Options{}), tc.port)
		if err != nil || ok || len(proofs) != 1 || proofs[0].Current != nil || proofs[0].RuntimeVerified ||
			proofs[0].Status != "unconfirmed" || proofs[0].Reason != "identity_mismatch" || len(proofs[0].Diagnostics) != 1 ||
			proofs[0].Diagnostics[0].Stage != apply.StageVerify || proofs[0].Diagnostics[0].Code != failure.CodeDrifted {
			t.Fatalf("wrong controller verified: %+v ok=%t err=%v", proofs, ok, err)
		}
	}
}

type verifyPort struct {
	*stationFaultPort
	after    func()
	closeErr error
}

func (p verifyPort) Open(ctx context.Context, d device.Device, f func(context.Context, ops.Session) error) (error, error) {
	err, closeErr := p.stationFaultPort.Open(ctx, d, f)
	if p.after != nil {
		p.after()
	}
	return err, errors.Join(closeErr, p.closeErr)
}

func TestStationPartialProofAndDiagnostics(t *testing.T) {
	t.Parallel()
	x := executeStationBatch(t, "complete", false, 2)
	v := h3c.New(h3c.Options{})
	for _, cause := range []error{context.Canceled, ops.ErrUnauthorized} {
		ctx, cancel := context.WithCancel(t.Context())
		ctx = operator.Operation{}.WithDeviceAuthorization(ctx, func(_ string, d device.Device) bool {
			return d.ID == x.review.Plans[0].Target().ID
		})
		port := verifyPort{stationFaultPort: x.port}
		if errors.Is(cause, context.Canceled) {
			port.after = cancel
		}
		prior := port.opens
		proofs, ok, err := bootstrap.VerifyAttempt(ctx, x.st, x.attempt, x.review, v, port)
		cancel()
		if !errors.Is(err, cause) || ok || len(proofs) != 1 || !proofs[0].RuntimeVerified || prior+1 != port.opens {
			t.Fatalf("unusable partial result: %v %+v %v", err, proofs, ok)
		}
	}
	x.ac.unreachable = true
	port := verifyPort{stationFaultPort: x.port, closeErr: failure.New(failure.CodeClosed, "device close")}
	proofs, ok, err := bootstrap.VerifyAttempt(t.Context(), x.st, x.attempt, x.review, v, port)
	if err != nil || ok || len(proofs) != 2 || proofs[0].Reason != "read_failed" || proofs[1].Reason != "close_failed" ||
		len(proofs[0].Diagnostics) != 2 || proofs[0].Diagnostics[0].Code != failure.CodeUnreachable ||
		proofs[0].Diagnostics[1].Stage != apply.StageClose || proofs[1].Diagnostics[0].Code != failure.CodeClosed {
		t.Fatalf("missing stage diagnostics: %+v %v", proofs, err)
	}
	x.ac.unreachable = false
	x.ac.blacklist = nil
	proofs, ok, err = bootstrap.VerifyAttempt(t.Context(), x.st, x.attempt, x.review, v, x.port)
	if err != nil || ok || proofs[0].Reason != "state_mismatch" || proofs[0].RuntimeVerified || !proofs[1].RuntimeVerified {
		t.Fatalf("state mismatch: %+v %v", proofs, err)
	}
}

func TestStationPreflightDurability(t *testing.T) {
	t.Parallel()
	x := executeStationFault(t, "complete", false)
	if _, err := bootstrap.FailStationPreflight(t.Context(), x.st, x.attempt, x.review, "ops", "index"); !errors.Is(err, action.ErrInvalid) {
		t.Fatalf("allowed local failure to conceal a write: %v", err)
	}
	at, err := njournal.StartAttempt(t.Context(), x.st.Root(), x.attempt.Plan)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = at.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := bootstrap.FailStationPreflight(ctx, x.st, at, x.review, "ops", "index"); err != nil {
		t.Fatal(err)
	}
	rep, err := bootstrap.ReadAttempt(t.Context(), x.st, at, x.review)
	if err != nil || !rep.Finished || rep.Preflight == nil || rep.Preflight.Sent || rep.Preflight.Stage != "index" || len(rep.Outcomes) != 0 {
		t.Fatalf("lost preflight report: %+v %v", rep, err)
	}
	prior := x.port.opens
	_, ok, err := bootstrap.VerifyAttempt(t.Context(), x.st, at, x.review, h3c.New(h3c.Options{}), x.port)
	if ok || !errors.Is(err, bootstrap.ErrStationNotSent) || prior != x.port.opens {
		t.Fatalf("unexpected device check: %v %v", ok, err)
	}
}

func TestStationProofRequiresConsistentIdentity(t *testing.T) {
	t.Parallel()
	x := executeStationFault(t, "complete", false)
	writes, saves := len(x.ac.writes), x.ac.saves
	for _, fault := range []string{"complete", "identity unavailable", "identity mismatch", "complete"} {
		x.port.fault = fault
		proofs, all, err := bootstrap.VerifyAttempt(t.Context(), x.st, x.attempt, x.review, h3c.New(h3c.Options{}), x.port)
		if err != nil || len(proofs) != 1 || len(x.ac.writes) != writes || x.ac.saves != saves {
			t.Fatalf("%s: verification changed execution or failed: %v", fault, err)
		}
		p := proofs[0]
		if fault == "identity mismatch" {
			if all || p.Current != nil || p.RuntimeVerified || p.Status != "unconfirmed" || p.Before == nil || p.After == nil ||
				len(p.Diagnostics) != 1 || p.Diagnostics[0].Code != failure.CodeDrifted || p.Diagnostics[0].Stage != apply.StageVerify {
				t.Fatalf("conflicting proof: %+v", p)
			}
		} else if !all || !p.RuntimeVerified || p.Status != "verified" {
			t.Fatalf("%s: %+v", fault, p)
		}
	}
}
