package workflow_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

var t0 = time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)

// controller is a fake H3C controller: fixture answers and a static
// blacklist.
type controller struct {
	mu          sync.Mutex
	answers     map[string]string
	blacklist   []string
	writes      []string
	unreachable bool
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

func (f *dialer) CanConnect(context.Context, device.Device) bool { return true }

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

func (s session) Collect(_ context.Context, commands []string) (capture.Capture, error) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	out := capture.Capture{Prompt: "<AC-1>"}
	for _, cmd := range commands {
		o := capture.Output{Command: cmd, RecordedAt: t0, Prompt: "<AC-1>"}
		switch body, ok := s.c.answers[cmd]; {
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
	return nil
}

func (session) Save(context.Context) error { return nil }
func (session) CanCheckpoint() bool        { return false }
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
	p := workflow.DefaultPolicy()
	p.Mode = cache.ModeLive
	v := h3c.New(h3c.Options{})
	caps, fresh, err := workflow.Collect(t.Context(), workflow.CollectRequest{
		Targets: targets, Dimensions: dims, Vendor: v, Dialer: f, Cache: st, Sightings: rec, Policy: p, Now: func() time.Time { return t0 },
	})
	res := workflow.SummarizeCollection(v, dims, caps, fresh)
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
	p = workflow.DefaultPolicy()
	caps, fresh, err = workflow.Collect(t.Context(), workflow.CollectRequest{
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

func TestRejectedProbeDoesNotRestoreHistoricalClients(t *testing.T) {
	t.Parallel()
	targets := acs(1)
	v := h3c.New(h3c.Options{})
	fake := newController(t)
	store, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	historic := capture.Capture{Host: targets[0].Mgmt, Prompt: "<AC-1>", Outputs: []capture.Output{{Command: h3c.CommandClients, Raw: fake.answers[h3c.CommandClients], RecordedAt: t0.Add(-24 * time.Hour)}}}
	if err := store.Save(t.Context(), historic); err != nil {
		t.Fatal(err)
	}
	delete(fake.answers, h3c.CommandClients)
	p := workflow.DefaultPolicy()
	p.Mode = cache.ModeLive
	dims := []evidence.Dimension{wireless.DimensionClients}
	caps, f, err := workflow.Collect(t.Context(), workflow.CollectRequest{Targets: targets, Dimensions: dims, Vendor: v, Dialer: &dialer{acs: map[netip.Addr]*controller{targets[0].Mgmt: fake}}, Cache: store, Policy: p, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	res := workflow.SummarizeCollection(v, dims, caps, f)
	if len(res.Receipts) != 1 || res.Receipts[0].Failure != failure.CodeRejected || res.Summary.Counts[batch.StateFailed] != 1 {
		t.Fatalf("rejected command reported as successful: %+v", res)
	}
	if got := res.Dimensions[targets[0].ID][wireless.DimensionClients]; got.Facts != 0 || got.Status.Complete() {
		t.Fatalf("historical observations leaked into current result: %+v", got)
	}
	saved, ok, err := store.Load(t.Context(), targets[0].Mgmt)
	if err != nil || !ok || len(v.Decode(saved).Clients.Facts) != 2 {
		t.Fatalf("historical evidence lost: %v", err)
	}
}

func TestMaxAgeRequiresCompleteParsedDimension(t *testing.T) {
	t.Parallel()
	target := acs(1)
	v := h3c.New(h3c.Options{})
	store, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	raw := capture.Capture{Host: target[0].Mgmt, Outputs: []capture.Output{{Command: h3c.CommandClients, Raw: "unrecognized output", RecordedAt: t0}}}
	if err := store.Save(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
	fake := &dialer{acs: map[netip.Addr]*controller{target[0].Mgmt: newController(t)}}
	dims := []evidence.Dimension{wireless.DimensionClients}
	caps, f, err := workflow.Collect(t.Context(), workflow.CollectRequest{Targets: target, Dimensions: dims, Vendor: v, Dialer: fake, Cache: store, Policy: workflow.DefaultPolicy(), Now: func() time.Time { return t0.Add(time.Second) }})
	if err != nil {
		t.Fatal(err)
	}
	if fake.opens != 1 || len(caps) != 1 || len(v.Decode(caps[0]).Clients.Facts) != 2 || len(f.Controllers) != 1 || f.Controllers[0].Receipt.Source != "collected" {
		t.Fatalf("unknown output qualified for reuse: %d sessions, %+v", fake.opens, f)
	}
}

// The request order differs from the sorted probe plan. One command succeeds
// at transport level but its parser cannot verify the table.
func TestPartialReceiptKeepsItsDimension(t *testing.T) {
	t.Parallel()
	target := acs(1)
	v := h3c.New(h3c.Options{})
	ctrl := newController(t)
	ctrl.answers[h3c.CommandDot1X] = "unrecognized output"
	store, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dims := []evidence.Dimension{wireless.DimensionDot1X, wireless.DimensionClients}
	p := workflow.DefaultPolicy()
	p.Mode = cache.ModeLive
	caps, fresh, err := workflow.Collect(t.Context(), workflow.CollectRequest{
		Targets: target, Dimensions: dims, Vendor: v, Cache: store, Policy: p,
		Dialer: &dialer{acs: map[netip.Addr]*controller{target[0].Mgmt: ctrl}}, Now: func() time.Time { return t0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	result := workflow.SummarizeCollection(v, dims, caps, fresh)
	if len(result.Receipts) != 1 || result.Summary.Counts[batch.StateFailed] != 1 {
		t.Fatalf("expected one failed device, got %+v", result)
	}
	receipts := result.Receipts[0].Dimensions
	if len(receipts) != 2 || receipts[0].Dimension != wireless.DimensionClients || receipts[1].Dimension != wireless.DimensionDot1X {
		t.Fatalf("unexpected probe plan: %+v", receipts)
	}
	for _, receipt := range receipts {
		status := result.Dimensions[target[0].ID][receipt.Dimension].Status
		if receipt.Status != status || receipt.Status.Complete() != (receipt.Dimension == wireless.DimensionClients) {
			t.Fatalf("dimension %s: parser %s, receipt %+v", receipt.Dimension, status, receipt)
		}
	}
}
