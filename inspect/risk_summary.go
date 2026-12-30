package inspect

import (
	"cmp"
	"context"
	"maps"
	"slices"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless/health"
)

// Confirmation describes the evidence for a rule condition. Neither value
// establishes a service outage, a root cause or a controller-wide role.
const (
	ConfirmationObserved          = "observed"
	ConfirmationNeedsVerification = "needs_verification"
)

// RiskGroup counts original findings under one effective rule policy.
// Count does not estimate distinct people, APs or service incidents.
type RiskGroup struct {
	Rule         string `json:"rule"`
	Severity     string `json:"severity"`
	Confirmation string `json:"confirmation"`
	PolicyID     string `json:"policy_id"`
	Count        int    `json:"count"`
}

type riskKey struct {
	rule         assess.RuleID
	severity     assess.Severity
	confirmation string
	policy       string
}

type riskGroups map[riskKey]int

func (r *Reader) riskKey(c health.ControllerReport, f *assess.Finding) riskKey {
	// A pinned sweep supplies no history of prior AP state changes.
	o := health.Occurrence{Finding: f, TimeMismatch: c.TimeMismatch(f.Rule)}
	confirmation := ConfirmationObserved
	if o.NeedsVerification() {
		confirmation = ConfirmationNeedsVerification
	}
	return riskKey{rule: f.Rule, severity: f.Severity, confirmation: confirmation, policy: r.Inspector.PolicyID(f.Rule)}
}

// RiskSummary reassesses a single authorized collection. Filtering precedes
// aggregation and pagination applies to complete groups, never to findings.
func (r *Reader) RiskSummary(ctx context.Context, q Query) (Page[RiskGroup], error) {
	if err := ValidateQuery("risk.summary", q); err != nil {
		return Page[RiskGroup]{}, err
	}
	return guarded(ctx, r, func(ctx context.Context) (Page[RiskGroup], error) {
		groups := make(riskGroups)
		base, err := r.risks(ctx, q, groups)
		if err != nil {
			return Page[RiskGroup]{}, err
		}
		return groups.page(base), ctx.Err()
	})
}

func (groups riskGroups) page(base Page[Finding]) Page[RiskGroup] {
	p := Page[RiskGroup]{Scope: base.Scope, Limit: base.Limit, Offset: base.Offset, Rows: []RiskGroup{},
		Observations: base.Observations, Gaps: base.Gaps, EvidenceIssues: base.EvidenceIssues}
	keys := slices.SortedFunc(maps.Keys(groups), func(a, b riskKey) int {
		return cmp.Or(cmp.Compare(b.severity, a.severity), cmp.Compare(a.rule, b.rule),
			cmp.Compare(a.confirmation, b.confirmation), cmp.Compare(a.policy, b.policy))
	})
	for _, k := range keys {
		if p.take() {
			p.Rows = append(p.Rows, RiskGroup{Rule: string(k.rule), Severity: k.severity.String(),
				Confirmation: k.confirmation, PolicyID: k.policy, Count: groups[k]})
		}
	}
	return p
}
