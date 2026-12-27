package workflow

import (
	"slices"
	"time"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
)

// StationImpact describes evidence at planning time, never a write result.
// The step binds the MAC, controller and action without expanding the scope of
// a managed review. A planned disconnect remains irreversible even if the
// preceding blacklist change has an inverse.
type StationImpact struct {
	Step                string          `json:"step"`
	Association         string          `json:"association"`
	AssociationAt       time.Time       `json:"association_at,omitzero"`
	StaticList          string          `json:"static_list,omitempty"`
	ConfigurationAt     time.Time       `json:"configuration_at,omitzero"`
	ConfigurationDigest evidence.Digest `json:"configuration_digest,omitempty"`
	Expected            string          `json:"expected"`
	Reversible          bool            `json:"reversible"`
}

// Impacts evaluates a plan against only the evidence already selected for it.
// Missing configuration never implies an empty list. Commands and mandatory
// preflight reads are unchanged even when the saved evidence suggests a no-op.
func (s StationScope) Impacts(plans []*change.Plan[action.State], targets []wireless.Target) []StationImpact {
	online := make(map[wireless.MAC][]wireless.Controller, len(targets))
	for _, t := range targets {
		online[t.MAC] = t.Online
	}
	out := make([]StationImpact, 0, len(plans))
	for _, plan := range plans {
		c, _ := action.Of(plan)
		host := plan.Target().Mgmt.String()
		i := StationImpact{Step: plan.Meta().ID, Association: "unknown", Expected: "recheck", Reversible: len(c.Script.Rollback) != 0}
		snap, found := s.Index.Snapshot(host)
		if found && !slices.Contains(s.UnknownOnline, host) && snap.Clients.Status.Complete() {
			i.Association, i.AssociationAt = "not_seen", snap.Clients.ObservedAt
			if slices.ContainsFunc(online[c.MAC], func(ac wireless.Controller) bool { return ac.Host == host }) {
				i.Association = "associated"
			}
		}
		if c.Action == action.KindKick {
			if i.Association == "associated" {
				i.Expected = "disconnect"
			}
		} else {
			i.StaticList = "unknown"
			if found {
				i.blacklist(snap, c)
			}
		}
		out = append(out, i)
	}
	return out
}

func (i *StationImpact) blacklist(s *wireless.Snapshot, c action.Change) {
	config, ok := s.Config()
	o := s.Configuration
	if !ok || config.StaticBlacklist == nil || !o.Status.Complete() || len(o.Issues) != 0 || o.ObservedAt.IsZero() || len(o.Sources) != 1 || !o.Sources[0].Digest.Valid() {
		return
	}
	i.ConfigurationAt, i.ConfigurationDigest = o.ObservedAt, o.Sources[0].Digest
	present := slices.Contains(config.StaticBlacklist, c.MAC)
	i.StaticList = "not_listed"
	if present {
		i.StaticList = "listed"
	}
	switch {
	case c.Satisfied(action.State{Present: present}):
		i.Expected = "already_satisfied"
	case c.Action == action.KindBlock:
		i.Expected = "add_static_entry"
	default:
		i.Expected = "remove_static_entry"
	}
}
