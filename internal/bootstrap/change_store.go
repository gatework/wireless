package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/gatework/netops/lease"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

// SavePlans stores the ordered, reviewed station actions under their full digest.
func SavePlans(ctx context.Context, root string, plans []*change.Plan[action.State], save bool, selection StationSelection) (string, error) {
	envs := make([]change.Envelope, 0, len(plans))
	for _, p := range plans {
		env, err := p.Envelope()
		if err != nil {
			return "", err
		}
		envs = append(envs, env)
	}
	review := StationReview{Save: save, Steps: envs, Selection: selection}
	id, err := review.digest()
	if err != nil {
		return "", err
	}
	st, err := store.Open(root)
	if err != nil {
		return "", err
	}
	_, err = st.WriteJSON(ctx, filepath.Join("plans", id+".json"), review)
	return id, err
}

// StationSelection preserves the exact lookup and the records that identified each station.
type StationSelection struct {
	Environment string               `json:"environment,omitempty"`
	Snapshot    string               `json:"snapshot,omitempty"`
	Inputs      []string             `json:"inputs"`
	Targets     []wireless.Target    `json:"targets"`
	Sources     []evidence.SourceRef `json:"sources,omitempty"`
}

// StationReview binds resolution evidence, device envelopes and the persistence decision.
type StationReview struct {
	Plans     []*change.Plan[action.State] `json:"-"`
	Selection StationSelection             `json:"selection"`
	Save      bool                         `json:"save"`
	Steps     []change.Envelope            `json:"steps"`
}

func (p StationReview) digest() (string, error) {
	if len(p.Steps) == 0 {
		return "", action.ErrInvalid
	}
	b, err := json.Marshal(p)
	return string(evidence.DigestOf(b)), err
}

// LoadPlans checks the complete order, controller, business action and vendor commands.
func LoadPlans(ctx context.Context, root, id string, rd action.Renderer) (*StationReview, error) {
	if !evidence.Digest(id).Valid() {
		return nil, action.ErrInvalid
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		return nil, err
	}
	review := &StationReview{}
	if err = st.ReadJSON(ctx, filepath.Join("plans", id+".json"), 0, review); err != nil {
		return nil, err
	}
	digest, err := review.digest()
	if err != nil || digest != id {
		return nil, fmt.Errorf("%w: reviewed plan digest", action.ErrInvalid)
	}
	codec, err := action.Codec()
	if err != nil {
		return nil, err
	}
	seen := map[string]*change.Plan[action.State]{}
	review.Plans = make([]*change.Plan[action.State], 0, len(review.Steps))
	for _, env := range review.Steps {
		raw, err := json.Marshal(env)
		if err != nil {
			return nil, err
		}
		p, err := codec.Decode(raw)
		if err != nil {
			return nil, err
		}
		c, ok := action.Of(p)
		if !ok || seen[p.Meta().ID] != nil || p.Target().Platform != h3c.Platform || p.Inverted() {
			return nil, action.ErrInvalid
		}
		script, err := rd.Render(c.Action, c.MAC)
		rendered, renderErr := c.Render(action.State{})
		if err != nil || renderErr != nil || !reflect.DeepEqual(script, c.Script) || !slices.Equal(rendered.Commands, p.Commands()) || !slices.Equal(rendered.Rollback, p.Script().Rollback) || p.Baseline() != action.Fingerprint(action.State{Present: c.Action != action.KindBlock}) {
			return nil, fmt.Errorf("%w: station action script or baseline", action.ErrInvalid)
		}
		if c.Requires != "" {
			parent := seen[c.Requires]
			if parent == nil || parent.Target().ID != p.Target().ID || parent.Target().Mgmt != p.Target().Mgmt {
				return nil, action.ErrInvalid
			}
			prev, _ := action.Of(parent)
			if prev.Action != action.KindBlock || prev.MAC != c.MAC {
				return nil, action.ErrInvalid
			}
		}
		seen[p.Meta().ID] = p
		review.Plans = append(review.Plans, p)
	}
	return review, nil
}

// CheckStationScope binds live operations to the reviewed inventory at the management address.
func (c *Config) CheckStationScope(review *StationReview) error {
	if c.bound && c.Environment == nil {
		return errInventory
	}
	name := ""
	if c.Environment != nil {
		name = c.Environment.Name
	}
	if review.Selection.Environment != name {
		return fmt.Errorf("%w: plan environment %q", action.ErrInvalid, review.Selection.Environment)
	}
	if c.Environment != nil {
		for _, p := range review.Plans {
			d := p.Target()
			if !c.hasController(d) {
				return fmt.Errorf("%w: controller identity changed at %s", action.ErrInvalid, d.Mgmt)
			}
		}
	}
	return nil
}

// AttemptReport records the outcomes and observation pairs of one application.
type AttemptReport struct {
	Execution string                     `json:"execution_id"`
	Plan      string                     `json:"plan_id"`
	Save      bool                       `json:"save_requested"`
	Finished  bool                       `json:"finished"`
	Readbacks map[string]StationReadback `json:"readbacks,omitempty"`
	Outcomes  []ops.Outcome              `json:"outcomes"`
}

// StationReadback retains each successful read around a possible write.
type StationReadback struct {
	Before *action.State `json:"before,omitempty"`
	After  *action.State `json:"after,omitempty"`
}

func storedState(ctx context.Context, st *store.Store, a *journal.Attempt, step, phase string) (*action.State, error) {
	var state action.State
	err := st.ReadJSON(ctx, attemptFile(a, phase+"/"+store.Name(step)+".json"), 0, &state)
	if err != nil {
		return nil, err
	}
	if !state.Digest.Valid() {
		return nil, action.ErrInvalid
	}
	return &state, nil
}

func attemptFile(a *journal.Attempt, name string) string {
	return filepath.Join("wireless", a.ID, name)
}

// ExecuteStations records the evidence around every write.
func ExecuteStations(ctx context.Context, st *store.Store, a *journal.Attempt, review *StationReview, rd action.Renderer, d ops.Dialer, now func() time.Time, locks *lease.Manager, actor string) (AttemptReport, error) {
	rep := AttemptReport{Execution: a.ID, Plan: a.Plan, Save: review.Save}
	id, err := review.digest()
	if err != nil || id != a.Plan {
		return rep, action.ErrInvalid
	}
	req := workflow.ApplyRequest{Leases: locks, Holder: lease.Holder{Tool: "wireless", Actor: actor, Purpose: a.ID}, Plans: review.Plans, Renderer: rd, Dialer: d, Save: review.Save, Now: now}
	if _, err := st.WriteJSON(ctx, attemptFile(a, "report.json"), rep); err != nil {
		return rep, err
	}
	req.Observed = func(ctx context.Context, p *change.Plan[action.State], s action.State, after bool) error {
		phase := "before"
		if after {
			phase = "after"
		}
		_, err := st.WriteJSON(ctx, attemptFile(a, phase+"/"+store.Name(p.Meta().ID)+".json"), s)
		return err
	}
	req.Journal = func(p *change.Plan[action.State]) apply.Journal { return a.Execution(p.Meta().ID, p.Target().ID) }
	out, runErr := workflow.Apply(ctx, req)
	rep.Outcomes = out
	rep.Finished = runErr == nil && len(out) == len(req.Plans)
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	_, err = st.WriteJSON(persist, attemptFile(a, "report.json"), rep)
	return rep, errors.Join(runErr, err)
}

// ReadAttempt fills interrupted summaries from the independently durable per-step journal.
func ReadAttempt(ctx context.Context, st *store.Store, a *journal.Attempt, review *StationReview) (AttemptReport, error) {
	rep := AttemptReport{Execution: a.ID, Plan: a.Plan, Save: review.Save}
	id, err := review.digest()
	if err != nil || id != a.Plan {
		return rep, action.ErrInvalid
	}
	err = st.ReadJSON(ctx, attemptFile(a, "report.json"), 0, &rep)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return rep, err
	}
	if rep.Execution != a.ID || rep.Plan != a.Plan || rep.Save != review.Save {
		return rep, action.ErrInvalid
	}
	byID := map[string]ops.Outcome{}
	for _, o := range rep.Outcomes {
		byID[o.Plan] = o
	}
	rep.Outcomes = nil
	rep.Readbacks = map[string]StationReadback{}
	for _, p := range review.Plans {
		o := byID[p.Meta().ID]
		o.Plan, o.Device = p.Meta().ID, p.Target()
		rec, err := a.Record(ctx, o.Plan, o.Device.ID)
		if err == nil {
			digest, err := p.Digest()
			if err != nil || rec.Identity.PlanDigest != digest || rec.Identity.PlanID != o.Plan || rec.Identity.Device.ID != o.Device.ID || rec.Identity.Device.Mgmt != o.Device.Mgmt || rec.Mode != apply.ModeExecute {
				return rep, action.ErrInvalid
			}
			o.Record = rec
		} else if !errors.Is(err, journal.ErrNotFound) {
			return rep, err
		} else {
			o.Record.Unconfirmed = true
		}
		before, err := storedState(ctx, st, a, o.Plan, "before")
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return rep, err
		}
		after, err := storedState(ctx, st, a, o.Plan, "after")
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return rep, err
		}
		rep.Readbacks[o.Plan] = StationReadback{Before: before, After: after}
		rep.Outcomes = append(rep.Outcomes, o)
	}
	return rep, nil
}

// StationProof compares a live read with the observations of one recorded action.
type StationProof struct {
	StationReadback
	Step    string        `json:"step"`
	Status  string        `json:"status"`
	Current *action.State `json:"current,omitempty"`
}

// VerifyAttempt observes each reviewed station through read commands only.
func VerifyAttempt(ctx context.Context, st *store.Store, a *journal.Attempt, review *StationReview, rd action.Renderer, d ops.Dialer) ([]StationProof, bool, error) {
	rep, err := ReadAttempt(ctx, st, a, review)
	if err != nil {
		return nil, false, err
	}
	var result []StationProof
	all := true
	read := workflow.ReadStation(rd)
	for i, p := range review.Plans {
		proof := StationProof{Step: p.Meta().ID, Status: "unconfirmed"}
		proof.StationReadback = rep.Readbacks[p.Meta().ID]
		c, _ := action.Of(p)
		o := rep.Outcomes[i]
		if proof.Before != nil {
			opErr, closeErr := d.Open(ctx, p.Target(), func(ctx context.Context, s ops.Session) error {
				current, err := read(ctx, s, p)
				if err == nil {
					proof.Current = &current
				}
				return err
			})
			if opErr == nil && closeErr == nil && proof.proves(c, o.Record) {
				proof.Status = "verified"
				if rep.Save && c.Action != action.KindKick && o.Record.Sent() && !o.Saved {
					proof.Status = "save_unconfirmed"
				}
			}
		}
		all = all && proof.Status == "verified"
		result = append(result, proof)
	}
	return result, all, ctx.Err()
}

func (p StationProof) proves(c action.Change, rec apply.Record) bool {
	if p.Before == nil || p.Current == nil || rec.Unconfirmed || !rec.Sent() && rec.Status != apply.StatusSatisfied {
		return false
	}
	if c.Action == action.KindKick && rec.Sent() {
		// A later departure cannot establish when the reviewed kick took effect.
		return p.Before.Present && p.After != nil && rec.Observed == action.Fingerprint(*p.After) && c.Effective(*p.Before, *p.After)
	}
	return c.Effective(*p.Before, *p.Current)
}
