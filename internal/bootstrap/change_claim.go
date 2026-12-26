package bootstrap

import (
	"context"
	"errors"
	"io"
	"path/filepath"

	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"

	"github.com/gatework/wireless/action"
)

// ErrStationPending tells callers to inspect the original execution before
// considering a new plan. The same digest can never perform another write.
var ErrStationPending = errors.New("bootstrap: prior station execution not confirmed")

// ErrStationAuthorization reports an absent or unusable one-time claim.
var ErrStationAuthorization = errors.New("bootstrap: missing or invalid station execution authorization")

// ErrStationSpent is a known failure. Even a failed precheck requires
// a new, explicitly reviewed authorization.
var ErrStationSpent = errors.New("bootstrap: station plan already used")

// A claim is created exactly once with the review, then atomically bound to
// the first attempt before it can open a device. A missing or undecodable
// claim is not an unused authorization.
type stationClaim struct {
	Plan      string `json:"plan"`
	Execution string `json:"execution"`
}

func claimPath(id string) string { return filepath.Join("claims", id+".json") }

func issueReview(ctx context.Context, st *store.Store, id string, review StationReview) error {
	plans, err := store.Open(filepath.Join(st.Root(), "plans"))
	if err != nil {
		return err
	}
	lock, err := plans.Lock(ctx, id, 0)
	if err != nil {
		return err
	}
	defer lock.Close()
	var stored StationReview
	err = plans.ReadJSON(ctx, id+".json", 0, &stored)
	switch {
	case err == nil:
		// Reissuing an identical digest must not clear the first execution.
		if existing, err := stored.digest(); err != nil || existing != id {
			return action.ErrInvalid
		}
		return nil
	case !errors.Is(err, store.ErrNotFound):
		return err
	}
	var claim stationClaim
	err = plans.ReadJSON(ctx, claimPath(id), 4096, &claim)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if _, err := plans.WriteJSON(ctx, claimPath(id), stationClaim{Plan: id, Execution: "unused"}); err != nil {
			return err
		}
	case err != nil:
		return err
	case claim.Plan != id:
		return action.ErrInvalid
	}
	_, err = plans.WriteJSON(ctx, id+".json", review)
	return err
}

// claimStation returns the first execution ID on repeated invocations.
// The caller may run a read-only check only after a confirmed success.
func claimStation(ctx context.Context, st *store.Store, a *journal.Attempt, review *StationReview) (string, error) {
	plans, err := store.OpenExisting(filepath.Join(st.Root(), "plans"))
	if err != nil {
		return "", err
	}
	lock, err := plans.Lock(ctx, a.Plan, 0)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	var claim stationClaim
	if err := plans.ReadJSON(ctx, claimPath(a.Plan), 4096, &claim); err != nil {
		return "", errors.Join(ErrStationAuthorization, err)
	}
	if claim.Plan != a.Plan || claim.Execution == "" {
		return "", ErrStationAuthorization
	}
	if claim.Execution == "unused" {
		claim.Execution = a.ID
		_, err := plans.WriteJSON(ctx, claimPath(a.Plan), claim)
		return "", err
	}
	if claim.Execution == a.ID {
		return claim.Execution, ErrStationPending
	}
	prior, err := journal.OpenAttempt(ctx, st.Root(), claim.Execution)
	if err != nil {
		return claim.Execution, errors.Join(ErrStationPending, err)
	}
	if closer, ok := any(prior).(io.Closer); ok {
		defer closer.Close()
	}
	report, err := ReadAttempt(ctx, st, prior, review)
	if err != nil || !report.Finished || len(report.Outcomes) != len(review.Plans) {
		return claim.Execution, errors.Join(ErrStationPending, err)
	}
	var result error
	for _, o := range report.Outcomes {
		if o.Record.Unconfirmed || o.Record.Sent() && !o.Succeeded() {
			return claim.Execution, ErrStationPending
		}
		if !o.Succeeded() {
			result = ErrStationSpent
		}
	}
	return claim.Execution, result
}
