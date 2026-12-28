package roam

import "github.com/gatework/wireless"

// Neighbourhood indexes a single immutable AP inventory for repeated coverage
// and sticky-client checks. It is safe to reuse across concurrent rules.
type Neighbourhood struct {
	params   Params
	snapshot *wireless.Snapshot
	policies *wireless.RadioPolicies
	byName   map[string]apLocation
	groups   map[string]int
	areas    map[string]int
	gaps     bool
}

type apLocation struct {
	group string
	area  string
}

// Neighbourhood compiles the area pattern once and counts running APs in
// each area and group. An unclassified AP can hide a neighbour but cannot
// invalidate a confirmed alternative.
func (p Params) Neighbourhood(s *wireless.Snapshot) *Neighbourhood {
	n := &Neighbourhood{params: p, snapshot: s}
	if s == nil || !s.AccessPoints.Status.Complete() {
		return n
	}
	if cfg, ok := s.Config(); ok && s.Configuration.Status.Complete() {
		n.policies = cfg.RadioPolicies()
	}
	n.byName = make(map[string]apLocation, len(s.AccessPoints.Facts))
	n.groups = make(map[string]int)
	n.areas = make(map[string]int)
	re := p.areaPattern()
	for i := range s.AccessPoints.Facts {
		ap := &s.AccessPoints.Facts[i]
		if _, duplicate := n.byName[ap.Name]; duplicate {
			// A repeated name cannot be counted as a distinct neighbour.
			n.byName = nil
			return n
		}
		n.byName[ap.Name] = apLocation{}
		if ap.State == wireless.APIdle {
			continue
		}
		if !ap.Running() || ap.Name == "" {
			n.gaps = true
			continue
		}
		area, _ := areaOf(re, ap.Name)
		n.byName[ap.Name] = apLocation{group: ap.Group, area: area}
		n.groups[ap.Group]++
		n.areas[area]++
	}
	return n
}

// Alternatives counts other running APs for a serving AP in this inventory.
// An empty key counts unclassified APs, so zero is known only if none exist.
func (n *Neighbourhood) Alternatives(serving *wireless.AccessPoint) (count int, basis string, known bool) {
	if serving == nil || !serving.Running() {
		return 0, "", false
	}
	at, ok := n.byName[serving.Name]
	if !ok {
		return 0, "", false
	}
	switch {
	case at.area != "":
		count = n.areas[at.area] - 1
		return count, BasisArea, count > 0 || !n.gaps && n.areas[""] == 0
	case at.group != "":
		count = n.groups[at.group] - 1
		return count, BasisGroup, count > 0 || !n.gaps && n.groups[""] == 0
	default:
		return 0, "", false
	}
}

// Sticky assesses a station on this controller without rescanning the APs.
func (n *Neighbourhood) Sticky(v *wireless.ClientView) Sticky {
	return n.params.sticky(n.snapshot, v, nil, n)
}
