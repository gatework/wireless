package cli

import (
	"cmp"
	"net/netip"
	"slices"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/conflict"
)

type conflictKey struct {
	host string
	ip   netip.Addr
}

type addressClaim struct {
	first    wireless.MAC
	multiple bool
	unknown  bool
}

// A missing address may hide another owner of any IP on this AC. A missing
// MAC affects only the reported address. Neither erases two known claimants.
func collectClaims(s *wireless.Snapshot, wanted map[netip.Addr]addressClaim) (incomplete bool) {
	incomplete = len(s.Clients.Issues) != 0
	for i := range s.Clients.Facts {
		c := &s.Clients.Facts[i]
		switch c.IPv4Status() {
		case wireless.AddressAbsent:
			continue
		case wireless.AddressUnknown, wireless.AddressInvalid, wireless.AddressScoped:
			incomplete = true
			continue
		case wireless.AddressPresent:
		}
		ip := c.IPv4.Unmap()
		claim, ok := wanted[ip]
		if !ok || claim.multiple {
			continue
		}
		switch {
		case c.MAC.IsZero() || !c.MAC.Unicast():
			claim.unknown = true
		case claim.first.IsZero():
			claim.first = c.MAC
		case claim.first != c.MAC:
			claim.multiple = true
		}
		wanted[ip] = claim
	}
	return incomplete
}

func (c addressClaim) label(incomplete bool) string {
	switch {
	case c.multiple:
		return accessMultiple
	case incomplete || c.unknown:
		return accessUnknown
	case c.first.IsZero():
		return accessNone
	default:
		return accessSingle
	}
}

// Scan each reporting controller's physical client table once. Keep only
// requested IPs, since a large site may have very few historical conflicts.
func addressOwners(ix *wireless.Index, groups []conflict.Group) map[conflictKey]string {
	current := make(map[conflictKey]string, len(groups))
	wanted := make(map[string]map[netip.Addr]addressClaim)
	for _, g := range groups {
		host := g.Controller.Host
		s, ok := ix.Snapshot(host)
		ip := wireless.AssociationAddress(g.IP, 32)
		if !ok || !ip.IsValid() || !s.HasFullClientTable() ||
			!wireless.SessionTimeVerified(s.Conflicts.ObservedAt, s.Clients.ObservedAt) ||
			g.Latest.IsZero() || g.Latest.After(s.Clients.ObservedAt) || g.Latest.After(s.Conflicts.ObservedAt) {
			current[conflictKey{host, g.IP}] = accessUnknown
			continue
		}
		if wanted[host] == nil {
			wanted[host] = make(map[netip.Addr]addressClaim)
		}
		wanted[host][ip] = addressClaim{}
	}
	incomplete := make(map[string]bool, len(wanted))
	for host, ips := range wanted {
		s, _ := ix.Snapshot(host)
		incomplete[host] = collectClaims(s, ips)
	}
	for _, g := range groups {
		k := conflictKey{g.Controller.Host, g.IP}
		if _, known := current[k]; !known {
			current[k] = wanted[k.host][k.ip.Unmap()].label(incomplete[k.host])
		}
	}
	return current
}

func (a *app) conflictOverview(groups []conflict.Group, ix *wireless.Index) map[conflictKey]string {
	current := addressOwners(ix, groups)
	counts := map[string]int{}
	var example netip.Addr
	for _, g := range groups {
		label := current[conflictKey{g.Controller.Host, g.IP}]
		counts[label]++
		if label == accessMultiple && !example.IsValid() {
			example = g.IP
		}
	}
	a.printf(accessConflicts, len(groups), counts[accessMultiple], counts[accessSingle]+counts[accessNone], counts[accessUnknown])
	a.printf(accessConflictHint)
	if example.IsValid() {
		a.printf(msgHealthStep, a.nextCommand("client", example.String(), "--symptom", "address"))
	}
	slices.SortStableFunc(groups, func(a, b conflict.Group) int {
		isMultiple := func(g conflict.Group) int {
			return boolRank(current[conflictKey{g.Controller.Host, g.IP}] == accessMultiple)
		}
		return cmp.Compare(isMultiple(b), isMultiple(a))
	})
	return current
}

// Keep physical sessions on the controller that reported them. One MAC
// can have multiple sessions, so match by row after the domain join.
func (a *app) sessionOverview(ix *wireless.Index, views []wireless.SessionView) map[*wireless.AuthSession]string {
	states := make(map[*wireless.AuthSession]string, len(views))
	for v := range ix.Physical().Clients() {
		// A same-MAC session is only a candidate when the station's
		// authenticator cannot be established from the local observations.
		kind, required := v.Access.Authenticator()
		if !required || v.Client.MAC.IsZero() || !v.Client.MAC.Unicast() {
			continue
		}
		session, status := v.Authorization()
		switch status {
		case wireless.SessionUnique:
			states[session] = authMatched
			if session.AuthorizedVLAN > 0 && session.AuthorizedVLAN <= 4094 && v.Client.VLAN > 0 && v.Client.VLAN <= 4094 && session.AuthorizedVLAN != v.Client.VLAN {
				states[session] = authMismatch
			}
		case wireless.SessionConflict, wireless.SessionAmbiguous:
			for _, s := range v.Sessions {
				if s.Kind == kind {
					states[s] = authConflict
				}
			}
		case wireless.SessionAbsent, wireless.SessionUnverified:
		}
	}
	priority := map[string]int{authMismatch: 0, authConflict: 1, "": 2, authMatched: 3}
	slices.SortStableFunc(views, func(a, b wireless.SessionView) int {
		return cmp.Compare(priority[states[a.Session]], priority[states[b.Session]])
	})
	counts := map[string]int{}
	var first wireless.MAC
	for _, v := range views {
		label := states[v.Session]
		counts[label]++
		if first.IsZero() && (label == authConflict || label == authMismatch) {
			first = v.Session.MAC
		}
	}
	a.printf(authSummary, len(views), counts[authMatched]+counts[authMismatch], counts[authMismatch], counts[authConflict], counts[""])
	if !first.IsZero() {
		a.printf(msgHealthStep, a.nextCommand("client", first.H3C(), "--symptom", "connect"))
	}
	if counts[""] > 0 {
		a.printf(authUnknownHint)
	}
	return states
}
