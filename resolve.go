package wireless

import (
	"net/netip"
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
	r := resolver{byMAC: map[MAC]*Target{}}
	if m, ok := q.MAC(); ok {
		r.add(m, EvidenceTyped)
	}
	exact := func(name string) bool { return q.Textual() && name != "" && strings.EqualFold(name, q.String()) }
	for _, s := range ix.snapshots {
		for _, c := range s.Clients.Facts {
			if q.MatchMAC(c.MAC) || q.MatchAddr(c.IPv4) || q.MatchAddr(c.IPv6) || exact(c.Username) {
				r.add(c.MAC, EvidenceClient)
			}
		}
		for _, a := range s.Sessions() {
			if q.MatchMAC(a.MAC) || q.MatchAddr(a.IPv4) || q.MatchAddr(a.IPv6) || exact(a.Username) {
				r.add(a.MAC, EvidenceSession)
			}
		}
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
	// A session-only match can still refer to a currently associated MAC.
	// Resolve locations independently of which input supplied the identity.
	if !q.hasMAC {
		ix.checkIdentities(r)
	}
	for _, t := range r.byMAC {
		if !t.Hint && !t.Ambiguous {
			t.Online = ix.Controllers(t.MAC)
		}
	}
	return r.targets()
}

type resolver struct {
	byMAC map[MAC]*Target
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
	slices.SortFunc(out, func(a, b Target) int { return strings.Compare(a.MAC.Hex(), b.MAC.Hex()) })
	return out
}

// Actionable excludes historical hints and ambiguous identities.
func Actionable(targets []Target) []Target {
	return slices.DeleteFunc(slices.Clone(targets), func(t Target) bool { return t.Hint || t.Ambiguous })
}

// Compare only reported attributes. A matching username cannot distinguish
// an in-progress handover from stale evidence on a different controller.
type identity struct {
	sources    []Controller
	user, ssid string
	ipv4, ipv6 netip.Addr
}

func (id *identity) add(ac Controller, user, ssid string, ipv4, ipv6 netip.Addr) bool {
	if n := len(id.sources); n == 0 || id.sources[n-1].Host != ac.Host {
		id.sources = append(id.sources, ac)
	}
	if id.user == "" {
		id.user = user
	}
	if id.ssid == "" {
		id.ssid = ssid
	}
	if !id.ipv4.IsValid() {
		id.ipv4 = ipv4
	}
	if !id.ipv6.IsValid() {
		id.ipv6 = ipv6
	}
	return (user == "" || strings.EqualFold(id.user, user)) && !different(id.ssid, ssid) &&
		!different(id.ipv4, ipv4) && !different(id.ipv6, ipv6)
}

func (ix *Index) checkIdentities(r resolver) {
	ids := make(map[MAC]*identity, len(r.byMAC))
	for m, t := range r.byMAC {
		if !t.Hint {
			ids[m] = &identity{}
		}
	}
	for i, s := range ix.snapshots {
		for j := range s.Clients.Facts {
			c := &s.Clients.Facts[j]
			id := ids[c.MAC]
			if id == nil {
				continue
			}
			if !id.add(s.Controller, c.Username, c.SSID, c.IPv4, c.IPv6) || ix.conflictingSession(i, c) {
				r.byMAC[c.MAC].Ambiguous = true
			}
		}
		for _, list := range [][]AuthSession{s.Dot1X.Facts, s.MAC.Facts} {
			for _, a := range list {
				if id := ids[a.MAC]; id != nil && !id.add(s.Controller, a.Username, a.SSID, a.IPv4, a.IPv6) {
					r.byMAC[a.MAC].Ambiguous = true
				}
			}
		}
	}
	for m, id := range ids {
		t := r.byMAC[m]
		if t.Ambiguous || len(id.sources) > 1 {
			t.Ambiguous = true
			t.Sources = id.sources
		}
	}
}

func (ix *Index) conflictingSession(i int, c *Client) bool {
	kind, required := c.Access().Authenticator()
	for _, a := range ix.sessions[stationKey{i, c.MAC}] {
		if !sameAssociation(c, a) || required && a.Kind != kind {
			return true
		}
	}
	return false
}
