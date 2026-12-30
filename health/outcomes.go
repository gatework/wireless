package health

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

// Keep unrelated rules comparable across upgrades. Revised measurement,
// roaming and session evidence must not close findings from the old model.
func policyVersion(id assess.RuleID) string {
	switch id {
	case RuleCochannel, RuleBandImbalance:
		return "wireless/health/v4"
	case RuleRadioDown, RuleRadioBusy, RulePoorQualityShare, RuleStickyClients, RulePolicyConflict, RuleClientNoSession, RuleDuplicateMAC, RulePingPong:
		return "wireless/health/v3"
	case RuleAPNotRunning, RuleAPEchoLoss, RuleLicenseLow, RuleCoverageHole:
		return "wireless/health/v2"
	default:
		return "wireless/health/v1"
	}
}

// Freeze the rule declaration and caller overrides together at engine
// construction. A later edit of either map cannot relabel earlier evidence.
func policyIdentities(catalog *assess.Catalog[Controller], policy assess.Policy, opts Options) (map[assess.RuleID]string, error) {
	ids := make(map[assess.RuleID]string)
	for _, m := range catalog.Metas() {
		defaults := make(map[string]any)
		for _, p := range m.Params {
			defaults[p.Name()] = p.DefaultValue()
		}
		value := []any{policyVersion(m.ID), m.ID, m.Severity, m.Requires, defaults, policy.OnlyEnabled, policy.Rules[m.ID]}
		switch m.ID {
		case RulePoorQualityShare:
			value = append(value, opts.Quality)
		case RuleStickyClients, RulePingPong, RuleCoverageHole:
			value = append(value, opts.Roaming)
		}
		b, err := json.Marshal(value)
		if err != nil {
			return nil, fmt.Errorf("health: invalid policy for %s: %w", m.ID, err)
		}
		ids[m.ID] = string(evidence.DigestOf(b))
	}
	return ids, nil
}

// Each rule owns a separate map. The assessment engine finishes all workers
// before failures are merged, so a shared Inspector needs no cross-run state.
type observations map[assess.RuleID]*ruleObservations

type ruleObservations struct {
	missing                 evidence.Dimension
	details                 map[string]*findingDetail
	subjects                map[string]string
	witnessed, timeMismatch bool
}

// Hardware augments a name when the inventory establishes an identity.
// Replacing an AP under the same name cannot close an earlier finding.
func apHardware(s *wireless.Snapshot) map[string]assess.SubjectPart {
	ids := make(map[string]assess.SubjectPart, len(s.AccessPoints.Facts))
	for _, ap := range s.AccessPoints.Facts {
		switch {
		case !ap.MAC.IsZero():
			ids[ap.Name] = assess.SubjectPart{Kind: "mac", Key: ap.MAC.String()}
		case ap.Serial != "":
			ids[ap.Name] = assess.SubjectPart{Kind: "serial", Key: ap.Serial}
		}
	}
	return ids
}

func (c Controller) object(s assess.Subject) string {
	if parts := s.Parts(); len(parts) > 1 && parts[1].Kind == "ap" {
		if id, ok := c.hardware[parts[1].Key]; ok {
			s = s.Child(id.Kind, id.Key)
		}
	}
	return s.ObjectKey("controller")
}

func (in *Inspector) observations(collect, witnessed bool) observations {
	out := make(observations, len(in.policies))
	for id := range in.policies {
		out[id] = &ruleObservations{witnessed: witnessed}
		if collect {
			out[id].subjects = make(map[string]string)
		}
	}
	return out
}

// Each rule has its own slot. A partial row never erases supported
// findings on other objects, or establishes a controller-wide pass.
func (c Controller) missing(id assess.RuleID, dim evidence.Dimension) {
	if o := c.observed[id]; o != nil {
		o.missing = dim
	}
}

// evaluated is called only after a rule's applicability and sampling checks.
// If the controller repeated an identity, neither record proves a recovery.
func (c Controller) evaluated(id assess.RuleID, subject assess.Subject) {
	o := c.observed[id]
	if o == nil || o.subjects == nil {
		return
	}
	key := c.object(subject)
	status := o.subjects
	if status[key] != "" {
		status[key] = "ambiguous"
		return
	}
	status[key] = "pass"
}

// complete overlays violations only after rule evaluation has finished.
func (c Controller) complete(a *assess.Assessment) {
	if c.observed == nil {
		return
	}
	for i := range a.Rules {
		r := &a.Rules[i]
		o := c.observed[r.Rule]
		if r.State != assess.RuleRan || o == nil {
			continue
		}
		if o.witnessed && o.timeMismatch {
			o.missing = "observation_time_mismatch"
		}
		if o.missing != "" {
			r.Missing = []evidence.Dimension{o.missing}
			if r.Findings == 0 {
				r.State, r.Reason = assess.RuleSkipped, assess.ReasonInsufficientEvidence
			}
		}
	}
	for _, f := range a.Findings {
		if o := c.observed[f.Rule]; o == nil || o.subjects == nil {
			continue
		}
		key := c.object(f.Subject)
		if c.observed[f.Rule].subjects[key] != "ambiguous" {
			c.observed[f.Rule].subjects[key] = "fail"
		}
	}
}

// Outcomes binds the evaluated subjects from RunCollected to a receipt.
// A missing client, radio or template never supplies a passing observation.
func (in *Inspector) Outcomes(r ControllerReport, base assess.Observation) []assess.Observation {
	id := assess.RuleID(base.Rule)
	base.Policy = in.policies[id]
	base.Subject = "controller"
	if base.Status != "pass" && base.Status != "fail" {
		return []assess.Observation{base}
	}
	o := r.observed[id]
	if o == nil || len(o.subjects) == 0 {
		base.Status = "unobserved"
		return []assess.Observation{base}
	}
	status := o.subjects
	rows := make([]assess.Observation, 0, len(status))
	for _, key := range slices.Sorted(maps.Keys(status)) {
		row := base
		row.Subject = key
		row.Status = status[key]
		rows = append(rows, row)
	}
	return rows
}

// Unobserved reports an evaluated rule without an eligible object, including
// skips caused by missing measurements. Failure-only aggregate rules cannot use
// the absence of object records to tell whether the check ran.
func (r ControllerReport) Unobserved(id assess.RuleID) bool {
	o := r.observed[id]
	if o == nil || len(o.subjects) != 0 {
		return false
	}
	switch id {
	case RuleAPNotRunning, RuleAPEchoLoss, RuleRadioBusy, RuleLicenseLow, RuleCoverageHole,
		RuleLegacySecurity, RuleSharedKeyOnly, RuleClientNoIPv4, RuleRecentConflicts,
		RuleClientNoSession, RulePoorQualityShare, RuleCochannel, RuleBandImbalance:
		return slices.ContainsFunc(r.Assessment.Rules, func(v assess.RuleOutcome) bool {
			return v.Rule == id && (v.State == assess.RuleRan ||
				v.State == assess.RuleSkipped && o.missing != "" && !(o.witnessed && o.timeMismatch))
		})
	default:
		return false
	}
}
