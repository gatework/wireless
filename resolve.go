package wireless

import (
	"bytes"
	"slices"
	"strings"
)

// Evidence kinds explain why a MAC became an action target.
const (
	EvidenceTyped    = "typed"    // the operator typed the full MAC
	EvidenceClient   = "client"   // an associated client matched
	EvidenceSession  = "session"  // an authentication session matched
	EvidenceBlocked  = "blocked"  // a blacklist entry matched
	EvidenceConflict = "conflict" // seen only in IP conflict history
)

// Target is one station an action may apply to: its MAC, the controllers
// where it is associated now, and what matched it.
type Target struct {
	MAC MAC `json:"mac"`
	// Online lists controllers reporting the station associated.
	Online []Controller `json:"online,omitempty"`
	// Evidence lists the kinds of records that matched, without repeats.
	Evidence []string `json:"evidence"`
	// Hint marks a target found only in blocked or historical records: it may have
	// held the address once, so it is shown but never acted on by itself.
	Hint bool `json:"hint,omitempty"`
	// Ambiguous marks conflicting identities behind an inferred target.
	// An operator can disambiguate by scope or specify the exact MAC.
	Ambiguous bool `json:"ambiguous,omitempty"`
	// Sources lists the reporting controllers of an ambiguous candidate.
	// Authentication evidence alone is not an online association.
	Sources []Controller `json:"sources,omitempty"`
}

// Resolve turns what an operator typed into action targets. Actions are
// destructive, so resolution is stricter than [Index.Find]:
//
//   - a full MAC resolves to itself even when no controller reports it,
//     so a station can be blocked before it joins;
//   - an IP or subnet resolves to the clients and sessions holding it now;
//     MACs seen only in conflict history are returned as hints;
//   - text resolves by exact username, never by substring;
//   - a MAC pattern resolves to every MAC it matches.
//
// Inferred targets reported by several controllers are ambiguous even
// when their attributes match. Targets are ordered by MAC.
func (ix *Index) Resolve(q Query) []Target {
	if m, ok := q.MAC(); ok {
		return ix.resolveMAC(m)
	}
	r := resolver{byMAC: map[MAC]*Target{}}
	for _, s := range ix.snapshots {
		for j := range s.Clients.Facts {
			c := &s.Clients.Facts[j]
			if q.matchClientAddress(c) || q.exactUser(c.Username) {
				r.add(c.MAC, EvidenceClient)
			}
		}
		r.sessions(q, s.Dot1X.Facts)
		r.sessions(q, s.MAC.Facts)
		r.historical(s, q)
	}
	// A session-only match can still refer to a currently associated MAC.
	// Resolve locations independently of which input supplied the identity.
	for _, t := range r.byMAC {
		if !t.Hint {
			ix.confirm(t)
		}
	}
	return r.targets()
}

// A typed MAC is explicit even if it has no current client record.
// Keep evidence in the same order as a full controller traversal.
func (ix *Index) resolveMAC(m MAC) []Target {
	r := resolver{byMAC: map[MAC]*Target{}}
	r.add(m, EvidenceTyped)
	for i := range ix.joins {
		j := &ix.joins[i]
		rows := j.stations[m]
		if rows.client != nil {
			r.add(m, EvidenceClient)
		}
		if len(rows.sessions) != 0 {
			r.add(m, EvidenceSession)
		}
		if len(j.blocked[m]) != 0 {
			r.add(m, EvidenceBlocked)
		}
	}
	if t := r.byMAC[m]; t != nil {
		t.Online = ix.controllers(m, TunnelView{})
	}
	return r.targets()
}

type resolver struct {
	byMAC map[MAC]*Target
}

func (r *resolver) historical(s *Snapshot, q Query) {
	for _, b := range s.Blocked.Facts {
		if q.MatchMAC(b.MAC) {
			r.add(b.MAC, EvidenceBlocked)
		}
	}
	for _, c := range s.Conflicts.Facts {
		if q.MatchAddr(c.IP) {
			r.hint(c.NewMAC)
			r.hint(c.OldMAC)
		}
	}
}

func (r *resolver) add(m MAC, evidence string) {
	if m.IsZero() {
		return
	}
	t, ok := r.byMAC[m]
	if !ok {
		t = &Target{MAC: m}
		r.byMAC[m] = t
	}
	t.Hint = evidence == EvidenceBlocked && (t.Hint || len(t.Evidence) == 0)
	if !slices.Contains(t.Evidence, evidence) {
		t.Evidence = append(t.Evidence, evidence)
	}
}

func (q Query) exactUser(name string) bool {
	return q.Textual() && name != "" && strings.EqualFold(name, q.String())
}

func (r *resolver) sessions(q Query, rows []AuthSession) {
	for j := range rows {
		a := &rows[j]
		if q.matchSessionAddress(a) || q.exactUser(a.Username) {
			r.add(a.MAC, EvidenceSession)
		}
	}
}

func (r *resolver) hint(m MAC) {
	if m.IsZero() {
		return
	}
	if _, ok := r.byMAC[m]; ok {
		return
	}
	r.byMAC[m] = &Target{MAC: m, Evidence: []string{EvidenceConflict}, Hint: true}
}

func (r *resolver) targets() []Target {
	out := make([]Target, 0, len(r.byMAC))
	for _, t := range r.byMAC {
		out = append(out, *t)
	}
	slices.SortFunc(out, func(a, b Target) int { return bytes.Compare(a.MAC[:], b.MAC[:]) })
	return out
}

// Actionable excludes historical hints and ambiguous identities.
func Actionable(targets []Target) []Target {
	return slices.DeleteFunc(slices.Clone(targets), func(t Target) bool { return t.Hint || t.Ambiguous })
}

// All claims matter, including sessions and associations which did not
// match the original query. Distinct views can share a management address.
func (ix *Index) confirm(t *Target) {
	sources := ix.byMAC[t.MAC]
	if len(sources) == 1 {
		i := sources[0]
		if ix.joins[i].consistent(ix.snapshots[i], t.MAC) {
			t.Online = ix.controllers(t.MAC, TunnelView{})
			return
		}
	}
	t.Ambiguous = true
	t.Sources = make([]Controller, 0, len(sources))
	for _, i := range sources {
		t.Sources = append(t.Sources, ix.snapshots[i].Controller)
	}
}

// A session alone can identify a station, but cannot establish that it is
// online. Reject competing rows even if one of them matches perfectly.
func (j *snapshotJoins) consistent(s *Snapshot, m MAC) bool {
	rows := j.stations[m]
	if rows.wrongKind || len(j.duplicates[m]) > 0 || len(rows.sessions) > 1 {
		return false
	}
	c := rows.client
	if c != nil && j.serving.Conflicting(c.APName) {
		return false
	}
	if len(rows.sessions) == 0 {
		return c != nil
	}
	a := rows.sessions[0]
	if !s.sessionVerified(a) {
		return false
	}
	if c == nil {
		return true
	}
	access := c.Access()
	kind, required := access.Authenticator()
	return (access == AccessUnknown || required && kind == a.Kind) && sameAssociation(c, a)
}
