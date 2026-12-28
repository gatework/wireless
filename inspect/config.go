package inspect

import (
	"context"
	"maps"
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

const configDim = wireless.DimensionConfiguration

// ConfiguredAP describes declarations, including members without a local AP view.
// A declaration alone says nothing about CAPWAP status.
type ConfiguredAP struct {
	Object       ObjectRef `json:"object"`
	GroupKey     string    `json:"group_key,omitempty"`
	Declared     bool      `json:"declared"`
	RadioIDs     []int     `json:"local_radio_ids"`
	Issue        string    `json:"issue,omitempty"`
	EvidenceRefs []string  `json:"evidence_refs"`
}

// ConfiguredService exposes an opaque join key and the declared access chain.
type ConfiguredService struct {
	Object       ObjectRef             `json:"object"`
	Facts        wireless.ServiceFacts `json:"facts"`
	EvidenceRefs []string              `json:"evidence_refs"`
}

func (s *sweep) configKey(kind, name string) string {
	if name == "" {
		return ""
	}
	return string(evidence.NewHasher("wireless/"+kind+"/v1").String("controller", s.key).String("name", name).Sum())
}

func (s *sweep) config() *wireless.Configuration {
	if !s.verified(configDim) {
		return nil
	}
	c, _ := s.snapshot.Config()
	return c
}

// ConfiguredAPs lists the union of AP declarations and AP group members.
func (r *Reader) ConfiguredAPs(ctx context.Context, q Query) (Page[ConfiguredAP], error) {
	if err := ValidateQuery("config.aps", q); err != nil {
		return Page[ConfiguredAP]{}, err
	}
	return facts(ctx, r, q, []evidence.Dimension{configDim}, configuredAPs)
}

func configuredAPs(ctx context.Context, p *Page[ConfiguredAP], s *sweep) error {
	cfg := s.config()
	if cfg == nil {
		p.gap("configuration_missing")
		return ctx.Err()
	}
	names := make(map[string]struct{}, len(cfg.APs))
	for name := range cfg.APs {
		names[name] = struct{}{}
	}
	for _, group := range cfg.Groups {
		for _, name := range group.APs {
			names[name] = struct{}{}
		}
	}
	index := cfg.RadioPolicies()
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		group, _, issue := index.Binding("", "", name)
		if issue != "" {
			p.gap(issue)
		}
		if !p.take() {
			continue
		}
		ap, declared := cfg.APs[name]
		ids := make([]int, 0, len(ap.Radios))
		for id := range ap.Radios {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		p.Rows = append(p.Rows, ConfiguredAP{
			Object:   ObjectRef{Kind: "ap", DeviceKey: s.key, APKey: APKey(s.key, name)},
			GroupKey: s.configKey("ap-group", group), Declared: declared, RadioIDs: ids, Issue: issue,
			EvidenceRefs: s.ids(configDim),
		})
	}
	return ctx.Err()
}

// Services lists declared templates without their names, SSIDs or endpoints.
func (r *Reader) Services(ctx context.Context, q Query) (Page[ConfiguredService], error) {
	if err := ValidateQuery("config.services", q); err != nil {
		return Page[ConfiguredService]{}, err
	}
	return facts(ctx, r, q, []evidence.Dimension{configDim}, func(ctx context.Context, p *Page[ConfiguredService], s *sweep) error {
		cfg := s.config()
		if cfg == nil {
			p.gap("configuration_missing")
			return ctx.Err()
		}
		for _, name := range slices.Sorted(maps.Keys(cfg.Templates)) {
			if err := ctx.Err(); err != nil {
				return err
			}
			f := wireless.InspectService(cfg, name)
			if f.Enabled == nil {
				p.gap("template_state_unverified")
			}
			if f.Reason != "" {
				p.gap(f.Reason)
			}
			if !p.take() {
				continue
			}
			p.Rows = append(p.Rows, ConfiguredService{
				Object: ObjectRef{Kind: "service", DeviceKey: s.key, ObjectKey: s.configKey("service", name)},
				Facts:  f, EvidenceRefs: s.ids(configDim),
			})
		}
		return ctx.Err()
	})
}

// CheckedService relates a single observed BSS to its explicit service binding.
type CheckedService struct {
	Object       ObjectRef                    `json:"object"`
	BSSID        string                       `json:"bssid"`
	VLAN         *int                         `json:"vlan"`
	ServiceKey   string                       `json:"service_key,omitempty"`
	Checks       []wireless.ServiceComparison `json:"checks"`
	EvidenceRefs []string                     `json:"evidence_refs"`
}

func (s *sweep) aligned(a, b evidence.Dimension) bool {
	return wireless.SessionTimeVerified(s.refs[a].ObservedAt, s.refs[b].ObservedAt)
}

// CheckService compares the current BSS against its pinned configuration.
// A missing or older dimension never removes the verified runtime row.
func (r *Reader) CheckService(ctx context.Context, q Query) (Page[CheckedService], error) {
	if err := ValidateQuery("service.check", q); err != nil {
		return Page[CheckedService]{}, err
	}
	query, _ := ExactTarget(q.Target, true)
	mac, _ := query.MAC()
	const bss = wireless.DimensionBSS
	return facts(ctx, r, q, []evidence.Dimension{bss, configDim, aps}, func(ctx context.Context, p *Page[CheckedService], s *sweep) error {
		if !s.verified(bss) {
			return ctx.Err()
		}
		snap, dims := s.serviceEvidence(p)
		for _, b := range snap.BSS.Facts {
			if err := ctx.Err(); err != nil {
				return err
			}
			if b.BSSID != mac {
				continue
			}
			check := wireless.CompareService(&snap, mac)
			for _, item := range check.Checks {
				if item.Verdict == "unknown" {
					p.gap(item.Reason)
				}
			}
			if p.take() {
				p.Rows = append(p.Rows, CheckedService{
					Object: ObjectRef{Kind: "bss", DeviceKey: s.key, APKey: APKey(s.key, b.APName), RadioID: b.RadioID},
					BSSID:  mac.String(), VLAN: positive(b.VLAN), ServiceKey: s.configKey("service", check.Template),
					Checks: check.Checks, EvidenceRefs: s.ids(dims...),
				})
			}
			return ctx.Err()
		}
		p.gap("bss_not_observed")
		return ctx.Err()
	})
}

// The BSS anchors the join. Group bindings also require an AP observation
// close to both the BSS and configuration, not just to one of them.
func (s *sweep) serviceEvidence(p *Page[CheckedService]) (wireless.Snapshot, []evidence.Dimension) {
	const bss = wireless.DimensionBSS
	snap := *s.snapshot
	dims := []evidence.Dimension{bss}
	if s.config() == nil || !s.aligned(bss, configDim) {
		if s.verified(configDim) {
			p.gap("observation_time_mismatch")
		}
		snap.Configuration = evidence.Observation[wireless.Configuration]{}
		snap.AccessPoints = evidence.Observation[wireless.AccessPoint]{}
		return snap, dims
	}
	dims = append(dims, configDim)
	if !s.verified(aps) || !s.aligned(bss, aps) || !s.aligned(configDim, aps) {
		if s.verified(aps) {
			p.gap("observation_time_mismatch")
		}
		snap.AccessPoints = evidence.Observation[wireless.AccessPoint]{}
		return snap, dims
	}
	return snap, append(dims, aps)
}
