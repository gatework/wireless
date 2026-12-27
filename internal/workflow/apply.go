package workflow

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/governance"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/rollout"

	"github.com/gatework/wireless/action"
)

// ApplyRequest executes station actions, one plan per controller.
type ApplyRequest struct {
	Authorize func(device.Device) error
	Policy    governance.Policy
	Leases    *lease.Manager
	Holder    lease.Holder
	Plans     []*change.Plan[action.State]
	Renderer  action.Renderer
	Dialer    ops.Dialer
	Journal   func(p *change.Plan[action.State]) apply.Journal
	// Save persists the configuration after a verified block or unblock.
	Save           bool
	SaveProcedures map[string]evidence.Digest
	// Recheck repeats only the prechecks of an already completed review.
	// A drifted step requires a new plan even if the same MAC returned.
	Recheck bool
	// Observed persists precheck and readback evidence for independent verification.
	Observed func(context.Context, *change.Plan[action.State], action.State, bool) error
	Now      func() time.Time
}

// DefaultControllerLimit bounds a whole authorization, regardless of how many
// single-controller rounds are needed to execute it.
const DefaultControllerLimit = 16

// CheckAuthority validates the entire request before consuming a one-shot
// review or opening any controller. Dispatch performs the same checks again.
func (r ApplyRequest) CheckAuthority(ctx context.Context) (ops.Governance, error) {
	if r.Now == nil {
		r.Now = time.Now
	}
	g, err := r.gate()
	if err != nil {
		return ops.Governance{}, err
	}
	for _, p := range r.Plans {
		if err := CheckStationAccess(ctx, p.Target(), r.Authorize); err != nil {
			return ops.Governance{}, err
		}
	}
	return g, nil
}

func (r ApplyRequest) gate() (ops.Governance, error) {
	if r.Authorize == nil || strings.TrimSpace(r.Holder.Actor) == "" {
		return ops.Governance{}, ops.ErrUnauthorized
	}
	if len(r.Plans) == 0 || r.Plans[0] == nil {
		return ops.Governance{}, action.ErrInvalid
	}
	first := r.Plans[0].Meta()
	seen := make(map[string]*change.Plan[action.State])
	devices := make(map[string]bool)
	for _, p := range r.Plans {
		if p == nil {
			return ops.Governance{}, action.ErrInvalid
		}
		meta := p.Meta()
		if meta.Ticket != first.Ticket || meta.Author != first.Author || seen[meta.ID] != nil {
			return ops.Governance{}, ops.ErrDenied
		}
		if c, ok := action.Of(p); !ok || c.Requires != "" && !action.LinkedKick(seen[c.Requires], p) {
			return ops.Governance{}, action.ErrInvalid
		}
		seen[meta.ID] = p
		d := p.Target()
		devices[cache.DeviceKey(d, d.Labels["view"])] = true
	}
	policy := r.Policy
	if policy.MaxDevices[governance.ClassNormal] == 0 {
		limits := map[governance.Class]int{}
		maps.Copy(limits, policy.MaxDevices)
		limits[governance.ClassNormal] = DefaultControllerLimit
		policy.MaxDevices = limits
	}
	g := ops.Governance{Policy: policy, Request: governance.Request{Class: governance.ClassNormal, Author: first.Author, Ticket: first.Ticket, Devices: len(devices), Now: r.Now()}}
	if !governance.Gate(policy, g.Request).Allowed {
		return ops.Governance{}, ops.ErrDenied
	}
	return g, nil
}

// Apply runs independent controllers concurrently. Each step has its own
// session, journal and outcome. A kick linked to a block runs only after
// the block has succeeded and any required save has been acknowledged.
func Apply(ctx context.Context, r ApplyRequest) ([]ops.Outcome, error) {
	if r.Now == nil {
		r.Now = time.Now
	}
	gate, err := r.CheckAuthority(ctx)
	if err != nil {
		return nil, err
	}
	authorize := func(d device.Device) error {
		req := gate.Request
		req.Now = r.Now()
		if !governance.Gate(gate.Policy, req).Allowed {
			return ops.ErrDenied
		}
		return r.Authorize(d)
	}
	if r.Dialer != nil {
		r.Dialer = stationDialer{Dialer: r.Dialer, authorize: authorize}
	}
	mode := apply.ModeExecute
	if r.Recheck {
		mode = apply.ModeDryRun
	}
	kickReady := map[string]bool{}
	var out []ops.Outcome
	for _, round := range rounds(r.Plans) {
		var ready []*change.Plan[action.State]
		for _, p := range round {
			c, ok := action.Of(p)
			if !ok {
				return out, failure.New(failure.CodeProtocol, "workflow: not a station action")
			}
			if !r.Recheck && c.Requires != "" && !kickReady[c.Requires] {
				o, err := r.skipDependent(ctx, p)
				out = append(out, o)
				if err != nil {
					return out, err
				}
				continue
			}
			ready = append(ready, p)
		}
		if len(ready) == 0 {
			continue
		}
		save, procedures := r.roundSaves(ready)
		rep, err := ops.Deploy(ctx, ops.DeployRequest[action.State]{
			Governance: &gate, Authorize: authorize, Reauthorize: authorize,
			Leases: r.Leases, Holder: r.Holder, Plans: ready, Dialer: r.Dialer,
			Read: readback(r.Renderer, r.Observed, authorize), Journal: r.Journal,
			Strategy: rollout.Strategy{WaveSize: min(len(round), batch.MaxWorkers), MaxFailures: len(round)},
			Mode:     mode, Save: save, SaveProcedures: procedures, Now: r.Now,
		})
		for _, w := range rep.Waves {
			for _, o := range w.Outcomes {
				// Compute the dependency from the original SDK outcome. An
				// independent startup read is not needed for a reviewed kick,
				// but any other failure must prevent the dependent write.
				kickReady[o.Plan] = mayFollowBlock(o, save)
				out = append(out, StationOutcome(o, save, r.Recheck))
			}
		}
		if err != nil {
			return out, fmt.Errorf("workflow: apply: %w", err)
		}
	}
	return out, nil
}

func mayFollowBlock(o ops.Outcome, save bool) bool {
	r := o.Record
	if !o.Succeeded() || r.Mode != apply.ModeExecute || r.Pending != nil {
		return false
	}
	if r.Status == apply.StatusSatisfied {
		return !r.Sent()
	}
	return r.Status == apply.StatusVerified && r.Acked > 0 &&
		(!save || SaveAcknowledged(r))
}

// SaveAcknowledged requires both the vendor confirmation and its durable step.
// It does not assert that the startup configuration was independently read.
func SaveAcknowledged(r apply.Record) bool {
	receipt := r.SaveReceipt
	return receipt != nil && receipt.Attempted && receipt.Sent && receipt.Confirmed &&
		!receipt.Uncertain && !r.Unconfirmed && r.Pending == nil &&
		slices.ContainsFunc(r.Steps, func(s apply.Step) bool { return s.Stage == apply.StageSave && s.Acked })
}

// StationOutcome applies the same save and replay requirements to live
// outcomes and outcomes reconstructed from a journal.
func StationOutcome(o ops.Outcome, save, recheck bool) ops.Outcome {
	// Both live and recovered outcomes must prove the save in the per-step
	// journal. A summary alone cannot attest a command or startup state.
	o.Saved, o.SaveReceipt = false, nil
	if o.Record.SaveReceipt != nil {
		receipt := *o.Record.SaveReceipt
		o.SaveReceipt = &receipt
		o.Saved = save && receipt.StartupVerified && SaveAcknowledged(o.Record)
	}
	switch {
	case save && o.Record.Sent() && !o.Saved && o.Succeeded():
		// Both a missing save receipt and ACK without startup proof need
		// human review. Keep the independently verified runtime status.
		o.Codes = append(o.Codes, failure.CodeUnconfirmed)
	case recheck && o.Record.Status == apply.StatusDryRun && o.Succeeded():
		// The SDK considers "ready to write" a successful dry run.
		// A replay can succeed only if the step is already satisfied.
		o.Codes = append(o.Codes, failure.CodeDrifted)
	}
	return o
}

// rounds splits plans so that each round holds at most one plan per
// device, keeping the plans' order.
func rounds(plans []*change.Plan[action.State]) [][]*change.Plan[action.State] {
	var out [][]*change.Plan[action.State]
	seen := map[string]int{}
	for _, p := range plans {
		id := p.Target().ID
		i := seen[id]
		seen[id]++
		if i == len(out) {
			out = append(out, nil)
		}
		out[i] = append(out[i], p)
	}
	// Save is configured per Deploy call. Only blacklist changes can save.
	var ordered [][]*change.Plan[action.State]
	for _, round := range out {
		var config, kicks []*change.Plan[action.State]
		for _, p := range round {
			c, _ := action.Of(p)
			if c.Action == action.KindKick {
				kicks = append(kicks, p)
			} else {
				config = append(config, p)
			}
		}
		if len(config) > 0 {
			ordered = append(ordered, config)
		}
		if len(kicks) > 0 {
			ordered = append(ordered, kicks)
		}
	}
	return ordered
}

// ReadStation checks the current grant before probing a reviewed station.
func ReadStation(rd action.Renderer, authorize func(device.Device) error) func(context.Context, ops.Session, *change.Plan[action.State]) (action.State, error) {
	return readback(rd, nil, authorize)
}

func readback(rd action.Renderer, observed func(context.Context, *change.Plan[action.State], action.State, bool) error, authorize func(device.Device) error) func(context.Context, ops.Session, *change.Plan[action.State]) (action.State, error) {
	var seen sync.Map
	return func(ctx context.Context, s ops.Session, p *change.Plan[action.State]) (action.State, error) {
		c, ok := action.Of(p)
		if !ok {
			return action.State{}, failure.New(failure.CodeProtocol, "workflow: not a station action")
		}
		// The grant may have changed during login or after the final write.
		if err := CheckStationAccess(ctx, p.Target(), authorize); err != nil {
			return action.State{}, err
		}
		got, err := ops.RunProbes(ctx, s, p.Target(), []ops.ProbeStage{{Commands: []string{c.Script.Readback}}})
		// BindCapture rejects a foreign host or device key before RunProbes
		// can return an output. A session or command mismatch is carried by
		// the output itself. Neither may supply station state.
		o, ok := got.Output(c.Script.Readback)
		if failure.Reason(err) == "capture_identity_mismatch" || o.Identity == cache.IdentityMismatch {
			return action.State{}, failure.Wrap(failure.CodeDrifted, "workflow: station readback", err).Because("identity_mismatch")
		}
		if err != nil {
			return action.State{}, err
		}
		if !ok || !o.OK() {
			return action.State{}, failure.New(failure.CodeRejected, "workflow: readback")
		}
		if err := CheckStationAccess(ctx, p.Target(), authorize); err != nil {
			return action.State{}, err
		}
		st, err := rd.Observe(c.Action, c.MAC, o.Raw)
		if err != nil {
			return action.State{}, failure.Wrap(failure.CodeRejected, "workflow: readback", err)
		}
		if observed != nil {
			_, after := seen.LoadOrStore(p, true)
			if err := observed(ctx, p, st, after); err != nil {
				return action.State{}, err
			}
		}
		return st, nil
	}
}

// The deploy API applies a single save policy to an entire round. Rounds
// are homogeneous, and kick and read-only rounds never authorize a save.
func (r ApplyRequest) roundSaves(ready []*change.Plan[action.State]) (bool, map[string]evidence.Digest) {
	first, _ := action.Of(ready[0])
	if r.Recheck || !r.Save || first.Action == action.KindKick {
		return false, nil
	}
	procedures := make(map[string]evidence.Digest, len(ready))
	for _, p := range ready {
		id := p.Target().ID
		procedures[id] = r.SaveProcedures[id]
	}
	return true, procedures
}
