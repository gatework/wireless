package bootstrap

import (
	"context"
	"errors"
	"maps"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/internal/workflow"
)

// StationFacts separates execution evidence from the vendor acknowledgement
// and an independent observation of the startup configuration.
type StationFacts struct {
	RuntimeVerified  bool            `json:"runtime_verified"`
	SaveRequired     bool            `json:"save_required"`
	SaveAcknowledged bool            `json:"save_acknowledged"`
	StartupVerified  bool            `json:"startup_verified"`
	SaveProcedure    evidence.Digest `json:"save_procedure,omitempty"`
}

func newAttemptReport(a *journal.Attempt, review *StationReview, actor string) AttemptReport {
	return AttemptReport{
		Execution: a.ID, Plan: a.Plan, Actor: actor, Save: review.Save,
		StationEvidence: review.Selection.StationEvidence,
		SavePolicy:      review.SavePolicy, SaveProcedures: maps.Clone(review.SaveProcedures),
	}
}

func (r *AttemptReport) setFacts(review *StationReview) {
	procedures := make(map[string]evidence.Digest)
	for _, p := range review.Plans {
		if c, _ := action.Of(p); review.Save && c.Action != action.KindKick {
			procedures[p.Meta().ID] = review.SaveProcedures[p.Target().ID]
		}
	}
	r.Facts = make(map[string]StationFacts, len(r.Outcomes))
	for _, o := range r.Outcomes {
		rec := o.Record
		procedure, requested := procedures[o.Plan]
		required := requested && rec.Sent()
		r.Facts[o.Plan] = StationFacts{
			RuntimeVerified: !rec.Unconfirmed && rec.Pending == nil &&
				(rec.Status == apply.StatusVerified || rec.Status == apply.StatusSatisfied),
			SaveRequired: required, SaveProcedure: procedure,
			SaveAcknowledged: required && workflow.SaveAcknowledged(rec),
			StartupVerified:  required && o.Saved,
		}
	}
}

// ErrStationNotSent denotes a known local failure before the first session.
var ErrStationNotSent = errors.New("wireless: station preflight failed before dispatch")

// PreflightFailure is a terminal local outcome. No claim or device was used.
type PreflightFailure struct {
	Stage string `json:"stage"`
	Sent  bool   `json:"sent"`
}

// FailStationPreflight records a local failure on a fresh attempt before
// the review has been claimed or any session opened.
func FailStationPreflight(ctx context.Context, st *store.Store, a *journal.Attempt, review *StationReview, actor, stage string) (AttemptReport, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	rep := newAttemptReport(a, review, actor)
	rep.Preflight = &PreflightFailure{Stage: stage}
	rep.Finished = true
	if err := checkPreflight(ctx, a, review, rep); err != nil {
		return rep, err
	}
	_, err := st.WriteJSON(ctx, attemptFile(st, a, "report.json"), rep)
	return rep, err
}

// A local summary may never conceal an independent journal record.
func checkPreflight(ctx context.Context, a *journal.Attempt, review *StationReview, rep AttemptReport) error {
	if !review.matches(a.Plan) || !rep.Finished || rep.Preflight.Sent || len(rep.Outcomes) != 0 || rep.Previous != "" ||
		(rep.Preflight.Stage != "output" && rep.Preflight.Stage != "index" && rep.Preflight.Stage != "authority") {
		return action.ErrInvalid
	}
	for _, p := range review.Plans {
		_, err := a.Record(ctx, p.Meta().ID, p.Target().ID)
		if err == nil {
			return action.ErrInvalid
		}
		if !errors.Is(err, journal.ErrNotFound) {
			return err
		}
	}
	return nil
}
