package wireless

import "slices"

// RadioPolicies indexes the AP membership of a single controller's
// configuration. Treat the configuration as immutable while using this index.
type RadioPolicies struct {
	cfg    *Configuration
	only   *string           // when set, this index can resolve just one AP
	groups map[string]string // empty value denotes multiple configured groups
}

// RadioPolicies builds an index once for all radios in this configuration.
func (c *Configuration) RadioPolicies() *RadioPolicies {
	index := &RadioPolicies{cfg: c}
	if c == nil {
		return index
	}
	members := 0
	for _, g := range c.Groups {
		members += len(g.APs)
	}
	index.groups = make(map[string]string, members)
	for name, g := range c.Groups {
		for _, ap := range g.APs {
			if prev, ok := index.groups[ap]; ok && prev != name {
				index.groups[ap] = ""
			} else {
				index.groups[ap] = name
			}
		}
	}
	return index
}

// RadioPoliciesFor prepares repeated lookups for one AP without allocating
// a controller-wide membership map. Use RadioPolicies for batched AP reads.
func (c *Configuration) RadioPoliciesFor(ap string) *RadioPolicies {
	index := &RadioPolicies{cfg: c, only: &ap}
	if c != nil && ap != "" {
		if group, found := c.radioGroup(ap); found {
			index.groups = map[string]string{ap: group}
		}
	}
	return index
}

// A present but empty group marks ambiguous membership.
func (c *Configuration) radioGroup(ap string) (group string, found bool) {
	for name, g := range c.Groups {
		if slices.Contains(g.APs, ap) {
			if found {
				return "", true
			}
			group, found = name, true
		}
	}
	return group, found
}

// Binding reconciles observed membership and model with configured facts.
// Empty group or model means neither source establishes the missing fact.
func (r *RadioPolicies) Binding(group, model, ap string) (resolvedGroup, resolvedModel, issue string) {
	if r == nil || r.cfg == nil {
		return "", "", "configuration_missing"
	}
	if ap == "" {
		return "", "", "missing_ap"
	}
	if r.only != nil && *r.only != ap {
		return "", "", "ap_scope_mismatch"
	}
	if configured, ok := r.groups[ap]; ok {
		switch {
		case configured == "":
			return "", "", "ambiguous_ap_group"
		case group != "" && group != configured:
			return "", "", "ap_group_mismatch"
		default:
			group = configured
		}
	}
	if cfg := r.cfg.APs[ap]; cfg.Model != "" {
		if model != "" && model != cfg.Model {
			return "", "", "ap_model_mismatch"
		}
		model = cfg.Model
	}
	return group, model, ""
}

// ResolvedRadioPolicy describes declared settings, never device defaults.
// Sources maps each logical setting to group_band, group_model or ap.
// Issue is a stable gap code. No AP, group, model or raw line is disclosed.
type ResolvedRadioPolicy struct {
	Policy  RadioPolicy       `json:"policy"`
	Sources map[string]string `json:"sources,omitempty"`
	Issue   string            `json:"issue,omitempty"`
}

// Resolve verifies a radio's binding, then applies group band, group model
// and individual AP settings in order. Check Issue before comparing runtime.
func (r *RadioPolicies) Resolve(group, model, ap string, radio int, band Band) ResolvedRadioPolicy {
	group, model, issue := r.Binding(group, model, ap)
	if issue != "" {
		return ResolvedRadioPolicy{Issue: issue}
	}
	g := r.cfg.Groups[group]
	switch {
	case radio < 1:
		return ResolvedRadioPolicy{Issue: "invalid_radio_id"}
	case !band.Valid() || band == BandUnset && len(g.Bands) > 0:
		return ResolvedRadioPolicy{Issue: "unknown_radio_band"}
	case model == "" && len(g.Models) > 0:
		return ResolvedRadioPolicy{Issue: "unknown_ap_model"}
	}
	sources := make(map[string]string)
	p := r.cfg.radioPolicy(group, model, ap, radio, band, sources)
	if p.Invalid {
		return ResolvedRadioPolicy{Issue: "invalid_radio_policy"}
	}
	if len(sources) == 0 {
		return ResolvedRadioPolicy{Issue: "missing_radio_policy"}
	}
	return ResolvedRadioPolicy{Policy: p, Sources: sources}
}

func (c *Configuration) radioPolicy(group, model, ap string, radio int, band Band, sources map[string]string) RadioPolicy {
	var p RadioPolicy
	if g, ok := c.Groups[group]; ok {
		if band != BandUnset {
			applyRadioPolicy(&p, g.Bands[band], "group_band", sources)
		}
		applyRadioPolicy(&p, g.Models[model][radio], "group_model", sources)
	}
	applyRadioPolicy(&p, c.APs[ap].Radios[radio], "ap", sources)
	if p.Enabled != nil {
		p.Enabled = new(*p.Enabled)
	}
	return p
}
