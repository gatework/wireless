package cli

import (
	"context"
	"errors"
	"maps"
	"slices"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

type stationVerification struct {
	bootstrap.StationEvidence
	Execution  string                   `json:"execution_id"`
	Plan       string                   `json:"plan_id"`
	Steps      []bootstrap.StationProof `json:"steps"`
	SavePolicy int                      `json:"save_policy,omitempty"`
	NotChecked int                      `json:"not_checked"`
	Stopped    string                   `json:"stopped,omitempty"`
}

func (a *app) renderVerification(report stationVerification, ok bool, err error) error {
	switch {
	case errors.Is(err, bootstrap.ErrStationNotSent):
		return term.WithIssue(errIncomplete, term.Issue{Code: "preflight_failed"})
	case err != nil && len(report.Steps) == 0:
		return err
	case errors.Is(err, ops.ErrUnauthorized):
		report.Stopped = "permission_denied"
	case errors.Is(err, context.Canceled):
		report.Stopped = "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		report.Stopped = "timeout"
	case err != nil:
		report.Stopped = "verification_failed"
	}
	var result error
	if !ok {
		reason := report.Stopped
		if reason == "" {
			for _, p := range report.Steps {
				if p.Reason != "" {
					reason = p.Reason
					break
				}
			}
		}
		result = term.WithIssue(errors.Join(errChangeUndecided, err), term.Issue{Code: "verification_incomplete", Reason: reason})
	}
	if a.json {
		return errors.Join(result, a.writeChangeResult("verify", report))
	}
	for _, proof := range report.Steps {
		a.printf("%s  %s  %s  %v\n", proof.Step, proof.Status, proof.Reason, proof.Diagnostics)
		a.renderStationFacts(proof.StationFacts)
	}
	if report.Stopped != "" {
		a.printf("复核中止 %s  未复核 %d 步\n", report.Stopped, report.NotChecked)
	}
	return result
}

func (a *app) renderStationFacts(f bootstrap.StationFacts) {
	a.printf("运行态已核验 %t", f.RuntimeVerified)
	if f.SaveRequired {
		a.printf("  保存已应答 %t  启动配置已核验 %t  保存流程摘要 %s", f.SaveAcknowledged, f.StartupVerified, f.SaveProcedure)
	}
	a.printf("\n")
}

func (a *app) renderSaveProcedures(policy int, procedures map[string]evidence.Digest) {
	if len(procedures) == 0 {
		return
	}
	a.printf("保存策略版本 %d\n", policy)
	for _, id := range slices.Sorted(maps.Keys(procedures)) {
		a.printf("控制器 %s  保存流程摘要 %s\n", term.SingleLine(id), procedures[id])
	}
}

// A failed plan has no plan ID. Bound the projection independently from
// the number of candidates, and never echo raw input or identity details.
type stationRejection struct {
	Issues  []stationPlanIssue `json:"issues"`
	Omitted int                `json:"omitted"`
}

type stationPlanIssue struct {
	Code                 string   `json:"code"`
	CandidateCount       int      `json:"candidate_count"`
	CandidateControllers []string `json:"candidate_controllers,omitempty"`
	Missing              []string `json:"missing_controllers,omitempty"`
	MissingCount         int      `json:"missing_count"`
	Next                 string   `json:"next"`
}

func planIssue(i workflow.StationIssue) stationPlanIssue {
	p := stationPlanIssue{
		CandidateCount: len(i.Candidates), MissingCount: len(i.Missing),
		Missing: i.Missing[:min(32, len(i.Missing))],
	}
	hosts := make(map[string]struct{})
	for _, candidate := range i.Candidates {
		for _, set := range [][]wireless.Controller{candidate.Sources, candidate.Online} {
			for _, controller := range set {
				if len(hosts) < 32 && controller.Host != "" {
					hosts[controller.Host] = struct{}{}
				}
			}
		}
	}
	p.CandidateControllers = slices.Sorted(maps.Keys(hosts))
	switch {
	case i.IdentityMismatch:
		p.Code, p.Next = "identity_mismatch", "review_controller_scope"
	case i.Ambiguous:
		p.Code, p.Next = "ambiguous_identity", "review_controller_scope"
	case len(i.Missing) != 0:
		p.Code, p.Next = "missing_evidence", "review_collection"
	case len(wireless.Actionable(i.Candidates)) == 0:
		p.Code, p.Next = "no_candidate", "review_target"
	default:
		p.Code, p.Next = "multiple_candidates", "review_target"
	}
	return p
}

func (a *app) rejectStationInputs(issues []workflow.StationIssue) error {
	if !a.json {
		for _, issue := range issues {
			a.stationIssue(issue)
		}
		return errIncomplete
	}
	const maxIssues = 32
	details := make([]stationPlanIssue, min(maxIssues, len(issues)))
	for i := range details {
		details[i] = planIssue(issues[i])
	}
	return a.rejectPlan(details, len(issues)-len(details))
}

func (a *app) rejectPlan(issues []stationPlanIssue, omitted int) error {
	err := a.writeChangeResult("plan", stationRejection{Issues: issues, Omitted: omitted})
	if err != nil {
		return err
	}
	a.resultReady = true
	return term.WithIssue(ncli.ErrNoData, term.Issue{Code: issues[0].Code, Field: "target"})
}
