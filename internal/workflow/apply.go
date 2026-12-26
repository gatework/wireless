package workflow

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/gatework/netops/lease"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/rollout"

	"github.com/gatework/wireless/action"
)

// ApplyRequest executes station actions, one plan per controller.
type ApplyRequest struct {
	Authorize func(device.Device) error
	Leases    *lease.Manager
	Holder    lease.Holder
	Plans     []*change.Plan[action.State]
	Renderer  action.Renderer
	Dialer    ops.Dialer
	Journal   func(p *change.Plan[action.State]) apply.Journal
	// Save persists the configuration after a verified block or unblock.
	Save bool
	// Recheck repeats only the prechecks of an already completed review.
	// A drifted step requires a new plan even if the same MAC returned.
	Recheck bool
	// Observed persists precheck and readback evidence for independent verification.
	Observed func(context.Context, *change.Plan[action.State], action.State, bool) error
	Now      func() time.Time
}

// Apply runs the plans. Actions on different controllers run at once;
// several actions on one controller run one after another, each round in
// its own session, so that every plan keeps its own journal and outcome.
// There is no canary or failure budget: the actions are independent.
func Apply(ctx context.Context, r ApplyRequest) ([]ops.Outcome, error) {
	mode := apply.ModeExecute
	if r.Recheck {
		mode = apply.ModeDryRun
	}
	succeeded := map[string]bool{}
	var out []ops.Outcome
	for _, round := range rounds(r.Plans) {
		var ready []*change.Plan[action.State]
		for _, p := range round {
			c, ok := action.Of(p)
			if !ok {
				return out, failure.New(failure.CodeProtocol, "workflow: not a station action")
			}
			if !r.Recheck && c.Requires != "" && !succeeded[c.Requires] {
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
		first, _ := action.Of(ready[0])
		save := !r.Recheck && r.Save && first.Action != action.KindKick
		rep, err := ops.Deploy(ctx, ops.DeployRequest[action.State]{
			Authorize: r.Authorize, Reauthorize: r.Authorize, Leases: r.Leases, Holder: r.Holder, Plans: ready, Dialer: r.Dialer, Read: readback(r.Renderer, r.Observed), Journal: r.Journal,
			Strategy: rollout.Strategy{WaveSize: min(len(round), batch.MaxWorkers), MaxFailures: len(round)},
			Mode:     mode, Save: save, Now: r.Now,
		})
		for _, w := range rep.Waves {
			for _, o := range w.Outcomes {
				o = StationOutcome(o, save, r.Recheck)
				out = append(out, o)
				succeeded[o.Plan] = o.Succeeded()
			}
		}
		if err != nil {
			return out, fmt.Errorf("workflow: apply: %w", err)
		}
	}
	return out, nil
}

// StationOutcome applies the same save and replay requirements to live
// outcomes and outcomes reconstructed from a journal.
func StationOutcome(o ops.Outcome, save, recheck bool) ops.Outcome {
	switch {
	case save && o.Record.Sent() && !o.Saved && o.Succeeded():
		// A failed final journal write can interrupt the session before
		// Save even when the record is subsequently finalized.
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

// ReadStation observes a station using the reviewed vendor command.
func ReadStation(rd action.Renderer) func(context.Context, ops.Session, *change.Plan[action.State]) (action.State, error) {
	return readback(rd, nil)
}

func readback(rd action.Renderer, observed func(context.Context, *change.Plan[action.State], action.State, bool) error) func(context.Context, ops.Session, *change.Plan[action.State]) (action.State, error) {
	var seen sync.Map
	return func(ctx context.Context, s ops.Session, p *change.Plan[action.State]) (action.State, error) {
		c, ok := action.Of(p)
		if !ok {
			return action.State{}, failure.New(failure.CodeProtocol, "workflow: not a station action")
		}
		got, err := s.Collect(ctx, []string{c.Script.Readback})
		if err != nil {
			return action.State{}, err
		}
		o, ok := got.Answer(c.Script.Readback)
		if !ok {
			return action.State{}, failure.New(failure.CodeRejected, "workflow: readback")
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
