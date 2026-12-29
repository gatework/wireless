package workflow_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/governance"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	njournal "github.com/gatework/netops/v2/store/journal"
	leasefile "github.com/gatework/netops/v2/store/lease"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

var t0 = time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)

// controller is a fake H3C controller: fixture answers and a static
// blacklist.
type controller struct {
	key                 string
	mu                  sync.Mutex
	answers             map[string]string
	blacklist           []string
	writes              []string
	unreachable         bool
	kickRead, kickAfter string
	rejected            bool
	saves               int
}

func newController(t *testing.T) *controller {
	t.Helper()
	c := &controller{answers: map[string]string{}}
	body, err := os.ReadFile(filepath.Join("..", "..", "vendors", "h3c", "testdata", "clients.txt"))
	if err != nil {
		t.Fatal(err)
	}
	c.answers[h3c.CommandClients] = string(body)
	return c
}

type dialer struct {
	mu    sync.Mutex
	acs   map[netip.Addr]*controller
	opens int
}

func (f *dialer) CheckCredentials(context.Context, device.Device) error { return nil }

func (f *dialer) Open(ctx context.Context, d device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	f.mu.Lock()
	f.opens++
	c := f.acs[d.Mgmt]
	f.mu.Unlock()
	if c == nil || c.unreachable {
		return failure.New(failure.CodeUnreachable, "fake"), nil
	}
	return fn(ctx, session{c: c}), nil
}

type session struct{ c *controller }

func (s session) Collect(_ context.Context, commands []string, _ *budget.Budget) (capture.Capture, error) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	out := capture.Capture{Prompt: "<AC-1>", DeviceKey: s.c.key}
	for _, cmd := range commands {
		o := capture.Output{Command: cmd, RecordedAt: t0, Prompt: "<AC-1>"}
		switch body, ok := s.c.answers[cmd]; {
		case cmd == h3c.CommandStaticBlacklist && s.c.rejected:
			o.Raw = "% Rejected"
		case strings.HasPrefix(cmd, "display wlan client mac-address "):
			o.Raw = cmd + "\n" + s.c.kickRead + "\n<AC-1>"
		case cmd == h3c.CommandStaticBlacklist:
			o.Raw = cmd + "\n" + strings.Join(s.c.blacklist, "\n") + "\n<AC-1>"
		case ok:
			o.Raw = body // fixtures carry their own echo and prompt
		default:
			o.Failure = failure.CodeRejected
		}
		out.Outputs = append(out.Outputs, o)
	}
	return out, nil
}

func (s session) Write(_ context.Context, cmd change.Command) error {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	s.c.writes = append(s.c.writes, cmd.Text)
	if m, ok := strings.CutPrefix(cmd.Text, "wlan static-blacklist mac-address "); ok {
		s.c.blacklist = append(s.c.blacklist, m)
	}
	if strings.HasPrefix(cmd.Text, "reset wlan client ") {
		s.c.kickRead = s.c.kickAfter
	}
	return nil
}

func stationLeases(t *testing.T) *lease.Manager {
	t.Helper()
	st, err := leasefile.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return lease.NewManager(st, nil)
}
func stationProcedure() (evidence.Digest, error) {
	drv, err := vendors.Builtin().Lookup(h3c.Platform)
	if err != nil {
		return "", err
	}
	return connector.SaveDigest(drv)
}
func (s session) CheckSave(ctx context.Context, approved evidence.Digest) error {
	actual, err := stationProcedure()
	if err != nil || actual != approved {
		return failure.New(failure.CodeDrifted, "save")
	}
	return ctx.Err()
}
func (s session) SaveReviewed(ctx context.Context, approved evidence.Digest, beforeSend func(context.Context) error) (ops.SaveReceipt, error) {
	if err := s.CheckSave(ctx, approved); err != nil {
		return ops.SaveReceipt{}, err
	}
	if err := beforeSend(ctx); err != nil {
		return ops.SaveReceipt{}, err
	}
	return s.Save(ctx)
}
func (s session) Save(context.Context) (ops.SaveReceipt, error) {
	s.c.saves++
	return ops.SaveReceipt{Attempted: true, Sent: true, Confirmed: true}, nil
}
func (session) CanCheckpoint() bool { return false }
func (session) Checkpoint(context.Context, string) error {
	return failure.New(failure.CodeUnsupported, "fake")
}
func (session) Rollback(context.Context, string) error {
	return failure.New(failure.CodeUnsupported, "fake")
}

type recorder struct {
	mu  sync.Mutex
	obs []roam.Observation
}

func (r *recorder) Append(_ context.Context, obs []roam.Observation) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.obs = append(r.obs, obs...)
	return nil
}

func acs(n int) []device.Device {
	out := make([]device.Device, n)
	for i := range n {
		a := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
		out[i] = device.Device{ID: a.String(), Mgmt: a, Platform: h3c.Platform}
	}
	return out
}

func TestCollectAndRefresh(t *testing.T) {
	t.Parallel()
	targets := acs(2)
	f := &dialer{acs: map[netip.Addr]*controller{targets[0].Mgmt: newController(t), targets[1].Mgmt: {unreachable: true}}}
	st, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	dims := []evidence.Dimension{wireless.DimensionClients}
	res, err := workflow.Collect(t.Context(), workflow.CollectRequest{
		Targets: targets, Dimensions: dims, Vendor: h3c.New(h3c.Options{}), Dialer: f, Store: st, Sightings: rec,
		Now: func() time.Time { return t0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Counts[batch.StateSucceeded] != 1 || res.Summary.Counts[batch.StateFailed] != 1 {
		t.Errorf("summary %+v", res.Summary.Counts)
	}
	if ds := res.Dimensions[targets[0].ID][wireless.DimensionClients]; ds.Facts != 2 || ds.Status != evidence.StatusComplete {
		t.Errorf("dimension summary %+v", ds)
	}
	if len(rec.obs) != 2 {
		t.Errorf("sightings %d", len(rec.obs))
	}
	opens := f.opens
	p := workflow.DefaultPolicy()
	caps, fresh, err := workflow.Refresh(t.Context(), workflow.RefreshRequest{
		Targets: targets[:1], Dimensions: dims, Vendor: h3c.New(h3c.Options{}), Dialer: f, Cache: st, Policy: p,
		Now: func() time.Time { return t0.Add(time.Minute) },
	})
	if err != nil || len(caps) != 1 || f.opens != opens {
		t.Fatalf("refresh within TTL: %d captures, %d opens, %v", len(caps), f.opens-opens, err)
	}
	if len(fresh.Controllers) != 1 || fresh.Controllers[0].Host != "198.51.100.1" || len(fresh.Controllers[0].Stale) != 0 {
		t.Errorf("freshness %+v", fresh.Controllers)
	}
}

// Wireless must render the exact choices of the linked NetOps runtime,
// including an old answer when selected and the independently failed attempt.
func TestRefreshForwardsNetOpsEvidence(t *testing.T) {
	t.Parallel()
	targets := acs(2)
	v := h3c.New(h3c.Options{})
	dims := []evidence.Dimension{wireless.DimensionClients, wireless.DimensionDot1X}
	dial := &dialer{acs: map[netip.Addr]*controller{targets[0].Mgmt: newController(t)}}
	now := func() time.Time { return t0.Add(time.Minute) }
	store := func(t *testing.T) *snapshot.Store {
		t.Helper()
		st, err := snapshot.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range targets {
			err = st.Save(t.Context(), capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
				{Command: h3c.CommandClients, RecordedAt: t0.Add(-time.Hour), Raw: "Total number of clients: 0"},
				{Command: h3c.CommandDot1X, RecordedAt: t0, Raw: "Total connections: 0"},
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
		return st
	}
	for _, mode := range []cache.Mode{cache.ModeAuto, cache.ModeLive} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			p := workflow.DefaultPolicy()
			p.Mode = mode
			var want ops.Refreshed
			wantErr := ops.Read(t.Context(), ops.RefreshRequest{
				Devices: targets, Dimensions: dims, Probes: v, Dialer: dial, Snapshots: store(t), Policy: p.Cache(), Now: now,
				RequireIdentity: mode == cache.ModeLive,
			}, func(group ops.Refreshed) error { want = group; return nil })
			caps, f, err := workflow.Refresh(t.Context(), workflow.RefreshRequest{
				Targets: targets, Dimensions: dims, Vendor: v, Dialer: dial, Cache: store(t), Policy: p, Now: now,
			})
			actual := make([]cache.Freshness, len(f.Controllers))
			for i, c := range f.Controllers {
				actual[i] = c.Freshness
			}
			canonicalizeCollections(caps, actual)
			canonicalizeCollections(want.Captures, want.Freshness)
			if (err == nil) != (wantErr == nil) || !reflect.DeepEqual(caps, want.Captures) || len(f.Controllers) != len(targets) {
				t.Fatalf("mode %s: captures %d/%d, controllers %d, error %v", mode, len(caps), len(want.Captures), len(f.Controllers), err)
			}
			for i, c := range f.Controllers {
				if c.Host != targets[i].Mgmt.String() || !reflect.DeepEqual(c.Freshness, want.Freshness[i]) {
					t.Errorf("controller %d lost its NetOps receipt", i)
				}
			}
			if mode == cache.ModeLive && (err == nil || len(caps) != 1 || caps[0].DeviceKey != cache.DeviceKey(targets[0], "") || f.Controllers[1].Failure != failure.CodeUnreachable) {
				t.Fatal("live query lost its partial result or used historical evidence")
			}
		})
	}
}

// Two independent reads have random collection IDs. Preserve the full
// one-to-one binding across outputs and both receipts when comparing them.
func canonicalizeCollections(caps []capture.Capture, fresh []cache.Freshness) {
	ids := map[string]string{"": ""}
	normalize := func(id string) string {
		if _, ok := ids[id]; !ok {
			ids[id] = strconv.Itoa(len(ids))
		}
		return ids[id]
	}
	for _, c := range caps {
		for i, o := range c.Outputs {
			c.Outputs[i].CollectionID = normalize(o.CollectionID)
		}
	}
	seen := map[*cache.Receipt]bool{}
	for _, f := range fresh {
		for _, r := range []*cache.Receipt{f.Receipt, f.Attempt} {
			if r == nil || seen[r] {
				continue
			}
			seen[r] = true
			for _, d := range r.Dimensions {
				for i, c := range d.Commands {
					d.Commands[i].CollectionID = normalize(c.CollectionID)
				}
			}
		}
	}
}

func TestApply_roundsPerController(t *testing.T) {
	t.Parallel()
	targets := acs(1)
	ac := newController(t)
	f := &dialer{acs: map[netip.Addr]*controller{targets[0].Mgmt: ac}}
	meta := change.Meta{ID: "block", Created: t0}
	var plans []*change.Plan[action.State]
	for i, s := range []string{"0200-5e10-0001", "0200-5e10-0002"} {
		m, _ := wireless.ParseMAC(s)
		meta.ID = "block-" + string(rune('a'+i))
		ps, err := action.Batch(meta, action.KindBlock, m, targets, nil, h3c.New(h3c.Options{}))
		if err != nil {
			t.Fatal(err)
		}
		plans = append(plans, ps...)
	}
	j := &journal{}
	outcomes, err := workflow.Apply(t.Context(), workflow.ApplyRequest{
		Plans: plans, Renderer: h3c.New(h3c.Options{}), Dialer: f,
		Leases: stationLeases(t), Holder: lease.Holder{Tool: "wireless", Actor: "ops"},
		Authorize: func(d device.Device) error {
			if d.ID != targets[0].ID {
				return ops.ErrUnauthorized
			}
			return nil
		},
		Journal: func(*change.Plan[action.State]) apply.Journal { return j },
		Now:     func() time.Time { return t0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(outcomes) != 2 || !outcomes[0].Succeeded() || !outcomes[1].Succeeded() {
		t.Fatalf("outcomes %+v", outcomes)
	}
	if f.opens != 2 || len(ac.blacklist) != 2 || !slices.Contains(ac.writes, "system-view") {
		t.Errorf("opens %d blacklist %v", f.opens, ac.blacklist)
	}
}

type journal struct {
	mu sync.Mutex
	n  int
}

func (j *journal) Write(context.Context, apply.Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.n++
	return nil
}

func TestStationChangeAttemptAndEffectProof(t *testing.T) {
	t.Parallel()
	for _, tc := range []string{"gone", "reassociated", "already listed", "no effect", "duration missing", "malformed", "block rejected"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			root := t.TempDir()
			v := h3c.New(h3c.Options{})
			ds := acs(2)
			m, _ := wireless.ParseMAC("0200-5e10-0001")
			plans, err := action.Batch(change.Meta{ID: "block", Created: t0}, action.KindBlock, m, ds, func(d device.Device) bool { return d.ID == ds[0].ID }, v)
			if err != nil {
				t.Fatal(err)
			}
			selection := bootstrap.StationSelection{Inputs: []string{m.H3C()}, Targets: []wireless.Target{{MAC: m, Evidence: []string{wireless.EvidenceTyped}}}}
			unsaved, err := bootstrap.SavePlans(ctx, root, plans, false, selection)
			if err != nil {
				t.Fatal(err)
			}
			id, err := bootstrap.SavePlans(ctx, root, plans, true, selection)
			if err != nil || id == unsaved {
				t.Fatal("save policy not bound", err)
			}
			review, err := bootstrap.LoadPlans(ctx, root, id, v)
			if err != nil || !review.Save {
				t.Fatal(review, err)
			}
			ctrl, other := newController(t), newController(t)
			line := "MAC address : " + m.H3C() + "\nOnline time : "
			ctrl.kickRead = line + "2hours"
			switch tc {
			case "already listed":
				ctrl.blacklist = []string{m.H3C()}
			case "reassociated":
				ctrl.kickAfter = line + "3seconds"
			case "no effect":
				ctrl.kickAfter = ctrl.kickRead
			case "duration missing":
				ctrl.kickAfter = line + "unknown"
			case "malformed":
				ctrl.kickAfter = "unknown response"
			case "block rejected":
				ctrl.rejected = true
			}
			f := &dialer{acs: map[netip.Addr]*controller{ds[0].Mgmt: ctrl, ds[1].Mgmt: other}}
			a, err := njournal.StartAttempt(ctx, root, id)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = a.Close() })
			st, err := store.OpenExisting(root)
			if err != nil {
				t.Fatal(err)
			}
			ctx = operator.Operation{}.WithDeviceAuthorization(ctx, func(string, device.Device) bool { return true })
			out, err := bootstrap.ExecuteStations(ctx, st, a, review, v, f, nil, stationLeases(t), "ops", governance.Policy{})
			if err != nil || !out.Finished || len(out.Outcomes) != 3 {
				t.Fatal(out, err)
			}
			at, err := njournal.OpenAttempt(ctx, root, a.ID)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = at.Close() })
			shown, err := bootstrap.ReadAttempt(ctx, st, at, review)
			if err != nil {
				t.Fatal(err)
			}
			rec := shown.Outcomes[1].Record
			kicked := slices.Contains(ctrl.writes, "reset wlan client mac-address "+m.H3C())
			if kicked != (tc != "block rejected") || shown.Outcomes[2].Succeeded() || !shown.Facts[shown.Outcomes[2].Plan].SaveAcknowledged || other.saves != 1 || tc == "already listed" && (ctrl.saves != 0 || len(ctrl.writes) != 1) {
				t.Fatal(tc, ctrl.writes, shown.Outcomes)
			}
			success := tc == "gone" || tc == "already listed" || tc == "reassociated"
			if (rec.Status == apply.StatusVerified) != success || rec.Mode != apply.ModeExecute {
				t.Fatal(rec)
			}
			beforeWrites, otherWrites := len(ctrl.writes), len(other.writes)
			switch tc {
			case "reassociated":
				ctrl.kickRead = line + "3hours"
			case "no effect", "duration missing", "malformed":
				ctrl.kickRead = "" // a later departure cannot prove the earlier kick
			}
			proofs, ok, err := bootstrap.VerifyAttempt(ctx, st, at, review, v, f)
			if err != nil || ok || len(proofs) != 3 || proofs[2].Status != "startup_unverified" || proofs[1].RuntimeVerified != success || len(ctrl.writes) != beforeWrites || len(other.writes) != otherWrites {
				t.Fatal(proofs, ok, err)
			}
			second, err := njournal.StartAttempt(ctx, root, id)
			if err != nil || second.ID == at.ID {
				t.Fatal(second, err)
			}
			t.Cleanup(func() { _ = second.Close() })
			if _, ok, err := bootstrap.VerifyAttempt(ctx, st, second, review, v, f); err != nil || ok {
				t.Fatal("empty attempt inherited prior evidence", err)
			}
		})
	}
}

func TestReviewedStationStepsAreBound(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	m, _ := wireless.ParseMAC("0200-5e10-0001")
	ds := acs(1)
	v := h3c.New(h3c.Options{})
	plans, err := action.Batch(change.Meta{ID: "review", Created: t0}, action.KindBlock, m, ds, func(device.Device) bool { return true }, v)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	id, err := bootstrap.SavePlans(ctx, root, plans, false, bootstrap.StationSelection{Inputs: []string{m.H3C()}})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("plans", id+".json")
	original, err := st.Read(ctx, path, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range []string{"order", "readback", "save", "input"} {
		var doc bootstrap.StationReview
		if err := json.Unmarshal(original, &doc); err != nil {
			t.Fatal(err)
		}
		switch edit {
		case "order":
			slices.Reverse(doc.Steps)
		case "readback":
			doc.Steps[1].Change = json.RawMessage(`{"action":"kick","script":{"readback":"other"}}`)
		case "save":
			doc.Save = true
		case "input":
			doc.Selection.Inputs = []string{"another station"}
		}
		if _, err := st.WriteJSON(ctx, path, doc); err != nil {
			t.Fatal(err)
		}
		if _, err := bootstrap.LoadPlans(ctx, root, id, v); !errors.Is(err, action.ErrInvalid) {
			t.Fatalf("accepted changed %s: %v", edit, err)
		}
	}
}

func TestCollectionDescribesThisAttempt(t *testing.T) {
	t.Parallel()
	targets := acs(1)
	d := targets[0]
	v := h3c.New(h3c.Options{})
	ac := newController(t)
	st, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	original := ac.answers[h3c.CommandClients]
	if err := st.Save(t.Context(), capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, d.Labels["view"]), Outputs: []capture.Output{{Command: h3c.CommandClients, Raw: original, RecordedAt: t0.Add(-time.Hour)}}}); err != nil {
		t.Fatal(err)
	}
	req := workflow.CollectRequest{Targets: targets, Dimensions: []evidence.Dimension{wireless.DimensionClients}, Vendor: v, Dialer: &dialer{acs: map[netip.Addr]*controller{d.Mgmt: ac}}, Store: st}
	delete(ac.answers, h3c.CommandClients)
	res, err := workflow.Collect(t.Context(), req)
	ds := res.Dimensions[d.ID][wireless.DimensionClients]
	if err != nil || res.Summary.Counts[batch.StateFailed] != 1 || !slices.Contains(res.Summary.Devices[0].Codes, failure.CodeRejected) || ds.Status.Complete() || ds.Facts != 0 || len(res.Receipts) != 1 || res.Receipts[0].Failure == "" || res.Receipts[0].Device.ID != d.ID {
		t.Fatalf("rejected: %+v, %v", res, err)
	}
	stored, ok, err := st.Load(t.Context(), d.Mgmt)
	if err != nil || !ok || len(v.Decode(stored).Clients.Facts) != 2 {
		t.Fatalf("historical clients: %v, %v", ok, err)
	}
	ac.answers[h3c.CommandClients] = strings.Replace(original, "Total number of clients: 2", "Total number of clients: 40", 1)
	rec := &recorder{}
	req.Sightings = rec
	res, err = workflow.Collect(t.Context(), req)
	ds = res.Dimensions[d.ID][wireless.DimensionClients]
	if err != nil || res.Summary.Counts[batch.StateFailed] != 1 || ds.Status != evidence.StatusPartial || ds.Facts != 2 || !slices.Contains(ds.Issues, "count_mismatch") {
		t.Fatalf("partial: %+v, %v", res, err)
	}
	if len(rec.obs) != 2 || !rec.obs[0].Incomplete || !rec.obs[1].Incomplete {
		t.Fatal("partial table lost its roaming gap")
	}
}

func TestPartialReceiptKeepsItsDimension(t *testing.T) {
	t.Parallel()
	for _, maxAge := range []time.Duration{0, time.Minute} {
		targets := acs(1)
		d := targets[0]
		ctrl := newController(t)
		ctrl.answers[h3c.CommandDot1X] = "unrecognized output"
		st, err := snapshot.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		dims := []evidence.Dimension{wireless.DimensionDot1X, wireless.DimensionClients}
		res, err := workflow.Collect(t.Context(), workflow.CollectRequest{Targets: targets, Dimensions: dims, Vendor: h3c.New(h3c.Options{}), Store: st, MaxAge: maxAge, Dialer: &dialer{acs: map[netip.Addr]*controller{d.Mgmt: ctrl}}, Now: func() time.Time { return t0 }})
		if err != nil || len(res.Receipts) != 1 || res.Summary.Counts[batch.StateFailed] != 1 {
			t.Fatalf("max age %s: %v %v", maxAge, res, err)
		}
		for _, dr := range res.Receipts[0].Dimensions {
			want := res.Dimensions[d.ID][dr.Dimension].Status
			if dr.Status != want || dr.Status.Complete() != (dr.Dimension == wireless.DimensionClients) {
				t.Errorf("max age %s: %s parsed as %s, receipt says %s", maxAge, dr.Dimension, want, dr.Status)
			}
		}
	}
}

func TestBoundedCollectionRejectsAnotherView(t *testing.T) {
	t.Parallel()
	d := acs(1)[0]
	ac := newController(t)
	ac.key = cache.DeviceKey(d, "another-view")
	st, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	v := h3c.New(h3c.Options{})
	original := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, ""), Outputs: []capture.Output{{Command: h3c.CommandClients, Raw: ac.answers[h3c.CommandClients], RecordedAt: t0.Add(-time.Hour)}}}
	if err := st.Save(t.Context(), original); err != nil {
		t.Fatal(err)
	}
	req := workflow.CollectRequest{Targets: []device.Device{d}, Dimensions: []evidence.Dimension{wireless.DimensionClients}, Vendor: v, Dialer: &dialer{acs: map[netip.Addr]*controller{d.Mgmt: ac}}, Store: st, Now: func() time.Time { return t0 }, MaxAge: time.Minute}
	got, err := workflow.Collect(t.Context(), req)
	if err != nil || got.Summary.Counts[batch.StateFailed] != 1 || len(got.Receipts) != 1 || got.Receipts[0].Failure == "" || got.Dimensions[d.ID][wireless.DimensionClients].Facts != 0 {
		t.Fatalf("foreign reply accepted: %+v, %v", got, err)
	}
	prior, ok, err := st.Load(t.Context(), d.Mgmt)
	if err != nil || !ok || prior.DeviceKey != original.DeviceKey || !prior.RecordedAt().Equal(original.RecordedAt()) {
		t.Fatalf("prior evidence changed: %v %v", ok, err)
	}
}

func TestStationPolicyBeforeDial(t *testing.T) {
	t.Parallel()
	v := h3c.New(h3c.Options{})
	plans, err := action.Batch(change.Meta{ID: "gate", Created: t0}, action.KindBlock, wireless.MAC{2, 0, 0, 0, 0, 1}, acs(workflow.DefaultControllerLimit+1), nil, v)
	if err != nil {
		t.Fatal(err)
	}
	port := &dialer{}
	req := workflow.ApplyRequest{Plans: plans[:1], Renderer: v, Dialer: port, Holder: lease.Holder{Actor: "ops"}}
	assertDenied := func(want error) {
		t.Helper()
		if _, err := workflow.Apply(t.Context(), req); !errors.Is(err, want) || port.opens != 0 {
			t.Fatalf("before dial: %v, opens %d", err, port.opens)
		}
	}
	assertDenied(ops.ErrUnauthorized)
	req.Authorize = func(device.Device) error { return nil }
	req.Holder.Actor = " "
	assertDenied(ops.ErrUnauthorized)
	req.Holder.Actor = "ops"
	req.Policy.RequireTicket = true
	assertDenied(ops.ErrDenied)
	req.Policy = governance.Policy{}
	req.Plans = plans
	assertDenied(ops.ErrDenied)
	req.Plans = plans[:2]
	req.Policy.MaxDevices = map[governance.Class]int{governance.ClassNormal: 1}
	assertDenied(ops.ErrDenied)
}

// One worker must give each controller a new timeout. A deadline shared by
// all targets makes a slow first controller starve every queued controller.
type deadlineDialer struct {
	*dialer
	deadlines []time.Time
}

func (d *deadlineDialer) Open(ctx context.Context, dev device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	deadline, _ := ctx.Deadline()
	d.deadlines = append(d.deadlines, deadline)
	return d.dialer.Open(ctx, dev, fn)
}

func TestRefreshControllerDeadline(t *testing.T) {
	t.Parallel()
	targets := acs(2)
	d := &deadlineDialer{dialer: &dialer{acs: map[netip.Addr]*controller{targets[0].Mgmt: newController(t), targets[1].Mgmt: newController(t)}}}
	st, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := workflow.DefaultPolicy()
	p.Mode, p.Timeout = workflow.ModeLive, 30*time.Second
	_, _, err = workflow.Refresh(t.Context(), workflow.RefreshRequest{
		Targets: targets, Dimensions: []evidence.Dimension{wireless.DimensionClients}, Vendor: h3c.New(h3c.Options{}), Dialer: d, Cache: st, Policy: p, Workers: 1, Now: func() time.Time { return t0 },
	})
	if err != nil || len(d.deadlines) != 2 || d.deadlines[0].IsZero() || !d.deadlines[1].After(d.deadlines[0]) {
		t.Fatalf("unexpected per-controller deadlines: %v (%v)", d.deadlines, err)
	}
}
