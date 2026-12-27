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

// Freeze the rule declaration and caller overrides together at engine
// construction. A later edit of either map cannot relabel earlier evidence.
func policyIdentities(catalog *assess.Catalog[Controller], policy assess.Policy, opts Options) (map[assess.RuleID]string, error) {
	ids := make(map[assess.RuleID]string)
	for _, m := range catalog.Metas() {
		defaults := make(map[string]any)
		for _, p := range m.Params {
			defaults[p.Name()] = p.DefaultValue()
		}
		value := []any{"wireless/health/v1", m.ID, m.Severity, m.Requires, defaults, policy.OnlyEnabled, policy.Rules[m.ID]}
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
type observations map[assess.RuleID]map[string]string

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

func (in *Inspector) observations() observations {
	out := make(observations, len(in.policies))
	for id := range in.policies {
		out[id] = make(map[string]string)
	}
	return out
}

// evaluated is called only after a rule's applicability and sampling checks.
// If the controller repeated an identity, neither record proves a recovery.
func (c Controller) evaluated(id assess.RuleID, subject assess.Subject) {
	if c.observed == nil {
		return
	}
	key := c.object(subject)
	status := c.observed[id]
	if status[key] != "" {
		status[key] = "ambiguous"
		return
	}
	status[key] = "pass"
}

// complete overlays violations only after rule evaluation has finished.
func (c Controller) complete(a assess.Assessment) {
	if c.observed == nil {
		return
	}
	for _, f := range a.Findings {
		key := c.object(f.Subject)
		if c.observed[f.Rule][key] != "ambiguous" {
			c.observed[f.Rule][key] = "fail"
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
	status := r.observed[id]
	if len(status) == 0 {
		base.Status = "unobserved"
		return []assess.Observation{base}
	}
	rows := make([]assess.Observation, 0, len(status))
	for _, key := range slices.Sorted(maps.Keys(status)) {
		row := base
		row.Subject = key
		row.Status = status[key]
		rows = append(rows, row)
	}
	return rows
}
