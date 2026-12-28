package inspect

import (
	"context"
	"maps"
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

// APDeployment reconciles two tables, never inferred network reachability.
// A nil flag means that evidence was unavailable. Only an explicit CAPWAP
// state can distinguish an idle AP from one absent from the inventory.
type APDeployment struct {
	Object             ObjectRef           `json:"object"`
	Configured         *bool               `json:"configured"`
	Observed           *bool               `json:"observed"`
	Presence           string              `json:"presence"`
	CAPWAP             string              `json:"capwap,omitempty"`
	ConfiguredGroupKey string              `json:"configured_group_key,omitempty"`
	ObservedGroupKey   string              `json:"observed_group_key,omitempty"`
	Checks             []SettingComparison `json:"checks"`
	EvidenceRefs       []string            `json:"evidence_refs"`
}

// CheckAPs joins configured AP names, group-only members and runtime inventory
// for a single authorized controller. Never compare independently paged lists.
func (r *Reader) CheckAPs(ctx context.Context, q Query) (Page[APDeployment], error) {
	if err := ValidateQuery("ap.check", q); err != nil {
		return Page[APDeployment]{}, err
	}
	return facts(ctx, r, q, []evidence.Dimension{configDim, aps}, func(ctx context.Context, p *Page[APDeployment], s *sweep) error {
		return s.deployments(ctx, p, q.APKey)
	})
}

type deploymentEntry struct {
	configured bool
	observed   *wireless.AccessPoint
}

// ConfiguredAPs uses the same union, without the runtime inventory.
func deploymentEntries(cfg *wireless.Configuration, inventory []wireless.AccessPoint) map[string]deploymentEntry {
	size := len(inventory)
	if cfg != nil {
		size = max(size, len(cfg.APs))
	}
	entries := make(map[string]deploymentEntry, size)
	if cfg != nil {
		for name := range cfg.APs {
			entries[name] = deploymentEntry{configured: true}
		}
		for _, group := range cfg.Groups {
			for _, name := range group.APs {
				entries[name] = deploymentEntry{configured: true}
			}
		}
	}
	for i := range inventory {
		ap := &inventory[i]
		row := entries[ap.Name]
		row.observed = ap
		entries[ap.Name] = row
	}
	return entries
}

func (s *sweep) deployments(ctx context.Context, p *Page[APDeployment], filter string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg := s.config()
	var inventory []wireless.AccessPoint
	if s.verified(aps) {
		inventory = s.snapshot.AccessPoints.Facts
	}
	issue := ""
	switch {
	case cfg == nil:
		issue = "configuration_missing"
	case !s.verified(aps):
		issue = "ap_inventory_unverified"
	case !s.aligned(aps, configDim):
		issue = "observation_time_mismatch"
	}
	if issue != "" {
		p.gap(issue)
	}
	entries := deploymentEntries(cfg, inventory)
	index := cfg.RadioPolicies()
	names := slices.AppendSeq(make([]string, 0, len(entries)), maps.Keys(entries))
	slices.Sort(names)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if filter != "" && filter != APKey(s.key, name) {
			continue
		}
		entry := entries[name]
		group, _, problem := index.Binding("", "", name)
		model := ""
		if cfg != nil {
			model = cfg.APs[name].Model
		}
		if entry.observed != nil && !entry.observed.State.Known() {
			p.gap("ap_state_unverified")
		}
		presence := entry.presence(issue)
		checks := entry.checks(presence, group, model, problem, issue)
		for _, check := range checks {
			if check.Verdict == "unknown" {
				p.gap(check.Reason)
			}
		}
		if p.take() {
			row := s.deploymentRow(name, group, entry)
			row.Presence, row.Checks = presence, slices.Clone(checks[:])
			p.Rows = append(p.Rows, row)
		}
	}
	if filter != "" && p.Total == 0 {
		p.gap("ap_not_found")
	}
	return ctx.Err()
}

func (s *sweep) deploymentRow(name, group string, entry deploymentEntry) APDeployment {
	row := APDeployment{
		Object:       ObjectRef{Kind: "ap", DeviceKey: s.key, APKey: APKey(s.key, name)},
		EvidenceRefs: s.ids(configDim, aps), ConfiguredGroupKey: s.configKey("ap-group", group),
	}
	if s.config() != nil {
		row.Configured = new(entry.configured)
	}
	if s.verified(aps) {
		row.Observed = new(entry.observed != nil)
	}
	if ap := entry.observed; ap != nil {
		row.CAPWAP = "unknown"
		if ap.State.Known() {
			row.CAPWAP = string(ap.State)
		}
		row.ObservedGroupKey = s.configKey("ap-group", ap.Group)
	}
	return row
}

func (e deploymentEntry) presence(issue string) string {
	switch {
	case issue != "":
		return "unknown"
	case e.observed == nil:
		return "configuration_only"
	case !e.configured:
		return "runtime_only"
	default:
		return "both"
	}
}

// Keep checks on the stack while counting off-page gaps. An ambiguous
// group does not erase a separately declared AP model.
func (e deploymentEntry) checks(presence, group, model, problem, issue string) [2]SettingComparison {
	checks := [2]SettingComparison{{Rule: "ap.group"}, {Rule: "ap.model"}}
	if presence != "both" {
		for i := range checks {
			checks[i].Verdict, checks[i].Reason = "not_applicable", presence
			if issue != "" {
				checks[i].Verdict, checks[i].Reason = "unknown", issue
			}
		}
	} else {
		checks[0].declared(group, e.observed.Group, "ap_group_unverified")
		checks[1].declared(model, e.observed.Model, "ap_model_unverified")
	}
	if problem != "" && issue == "" {
		checks[0].Verdict, checks[0].Reason = "unknown", problem
	}
	return checks
}

func (c *SettingComparison) declared(want, got, missing string) {
	switch {
	case want == "":
		c.Verdict, c.Reason = "not_applicable", "not_declared"
	case got == "":
		c.Verdict, c.Reason = "unknown", missing
	default:
		c.equal(want == got)
	}
}
