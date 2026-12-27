package wireless

import (
	"iter"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// snapshotJoins stores row numbers rather than copies of the potentially
// large conflict history. Both inverted lists retain the capture order.
type snapshotJoins struct {
	byMAC     map[MAC][]int
	byIP      map[netip.Addr][]int
	bss       map[MAC]*BSS
	templates map[string]string
}

func buildJoins(s *Snapshot) snapshotJoins {
	var j snapshotJoins
	if len(s.Conflicts.Facts) > 0 {
		j.byMAC = make(map[MAC][]int)
		j.byIP = make(map[netip.Addr][]int)
	}
	for i, c := range s.Conflicts.Facts {
		if !c.NewMAC.IsZero() {
			j.byMAC[c.NewMAC] = append(j.byMAC[c.NewMAC], i)
		}
		if c.OldMAC != c.NewMAC && !c.OldMAC.IsZero() {
			j.byMAC[c.OldMAC] = append(j.byMAC[c.OldMAC], i)
		}
		if c.IP.IsValid() {
			j.byIP[c.IP] = append(j.byIP[c.IP], i)
		}
	}
	if len(s.BSS.Facts) > 0 {
		j.bss = make(map[MAC]*BSS, len(s.BSS.Facts))
	}
	for i := range s.BSS.Facts {
		b := &s.BSS.Facts[i]
		if b.BSSID.IsZero() {
			continue
		}
		if _, exists := j.bss[b.BSSID]; exists {
			j.bss[b.BSSID] = nil
		} else {
			j.bss[b.BSSID] = b
		}
	}
	if cfg, ok := s.Config(); ok && len(cfg.Templates) > 0 {
		j.templates = make(map[string]string, len(cfg.Templates))
		for name, t := range cfg.Templates {
			if !t.Enabled || t.SSID == "" {
				continue
			}
			if _, exists := j.templates[t.SSID]; exists {
				name = ""
			}
			j.templates[t.SSID] = name
		}
	}
	return j
}

func (j snapshotJoins) template(cfg *Configuration, c *Client) (ServiceTemplate, bool) {
	name := j.templates[c.SSID]
	if b, found := j.bss[c.BSSID]; found {
		if b == nil || different(b.APName, c.APName) || different(b.RadioID, c.RadioID) || different(b.SSID, c.SSID) {
			return ServiceTemplate{}, false
		}
		if b.Template != "" {
			name = b.Template
		}
	}
	t, ok := cfg.Templates[name]
	if name == "" || !ok || !t.Enabled || different(t.SSID, c.SSID) {
		return ServiceTemplate{}, false
	}
	return t, true
}

func (j snapshotJoins) conflicts(rows []IPConflict, c *Client) []IPConflict {
	mac, ip := j.byMAC[c.MAC], j.byIP[c.IPv4]
	if len(mac)+len(ip) == 0 {
		return nil
	}
	out := make([]IPConflict, 0, len(mac)+len(ip))
	for len(mac) > 0 && len(ip) > 0 {
		i := min(mac[0], ip[0])
		out = append(out, rows[i])
		if mac[0] == i {
			mac = mac[1:]
		}
		if ip[0] == i {
			ip = ip[1:]
		}
	}
	for _, i := range mac {
		out = append(out, rows[i])
	}
	for _, i := range ip {
		out = append(out, rows[i])
	}
	return out
}

type association struct {
	snapshot int
	client   *Client
}

// APDetail attaches each station and BSS only to the unique AP that
// served it on the same controller. Conflicting AP claims stay visible.
type APDetail struct {
	APView
	BSS     []BSS        `json:"bss"`
	Clients []ClientView `json:"clients"`
}

// FindAPs returns details for matching APs in inventory order. Each controller's
// client and BSS tables are scanned at most once, even for a broad name search.
func (ix *Index) FindAPs(q Query) []APDetail {
	var out []APDetail
	for i, s := range ix.snapshots {
		views := ix.matchAPs(i, q)
		if len(views) == 0 {
			continue
		}
		out = slices.Grow(out, len(views))
		selected := make(map[string]int, len(views))
		for _, v := range views {
			detail := APDetail{APView: v}
			if !v.APConflict {
				selected[v.AP.Name] = len(out)
				if v.Clients > 0 {
					detail.Clients = make([]ClientView, 0, v.Clients)
				}
			}
			out = append(out, detail)
		}
		for _, b := range s.BSS.Facts {
			if n, ok := selected[b.APName]; ok {
				out[n].BSS = append(out[n].BSS, b)
			}
		}
		for j := range s.Clients.Facts {
			c := &s.Clients.Facts[j]
			if n, ok := selected[c.APName]; ok {
				out[n].Clients = append(out[n].Clients, ix.clientView(i, c))
			}
		}
	}
	return out
}

// ClientsOn iterates stations of one controller without materializing
// unrelated controllers' views.
func (ix *Index) ClientsOn(host string) iter.Seq[ClientView] {
	return func(yield func(ClientView) bool) {
		for i, s := range ix.snapshots {
			if s.Controller.Host != host {
				continue
			}
			for j := range s.Clients.Facts {
				if !yield(ix.clientView(i, &s.Clients.Facts[j])) {
					return
				}
			}
		}
	}
}

// IPv4Owners iterates the original association records for an IPv4 address,
// in snapshot order. A shared address does not establish a shared routing domain.
func (ix *Index) IPv4Owners(addr netip.Addr) iter.Seq2[Controller, *Client] {
	return func(yield func(Controller, *Client) bool) {
		for _, a := range ix.byIP[AssociationAddress(addr, 32)] {
			if !yield(ix.snapshots[a.snapshot].Controller, a.client) {
				return
			}
		}
	}
}

// Band uses the serving radio's explicit band when available. Channel
// numbers alone cannot distinguish 6 GHz from the older bands.
func (v *ClientView) Band() Band {
	if v.Radio != nil {
		if b := v.Radio.Band(); b != BandUnset {
			return b
		}
	}
	return v.Client.Band()
}

// Authenticator reports the authenticator expected for this access method.
func (a AccessMethod) Authenticator() (AuthKind, bool) {
	switch a {
	case AccessDot1X:
		return AuthDot1X, true
	case AccessPSKMAC, AccessMAC, AccessMACPortal:
		return AuthMAC, true
	case AccessUnknown, AccessPSK, AccessPortal, AccessOpen:
	}
	return "", false
}

// MatchingSessions excludes sessions from other authenticators and known
// conflicting association contexts. Sessions retains all same-MAC evidence.
func (v *ClientView) MatchingSessions() []*AuthSession {
	kind, required := v.Access.Authenticator()
	if !required && v.Access != AccessUnknown {
		return nil
	}
	var matches []*AuthSession
	for _, a := range v.Sessions {
		if a != nil && (!required || a.Kind == kind) && sameAssociation(v.Client, a) {
			matches = append(matches, a)
		}
	}
	return matches
}

// SessionStatus records the result of joining same-MAC evidence.
type SessionStatus string

// Outcomes of matching authentication records to an association.
const (
	SessionAbsent     SessionStatus = "absent"
	SessionUnique     SessionStatus = "unique"
	SessionConflict   SessionStatus = "conflict"
	SessionAmbiguous  SessionStatus = "ambiguous"
	SessionUnverified SessionStatus = "unverified"
)

// SessionTimeVerified requires independent, reasonably close table times.
func SessionTimeVerified(client, session time.Time) bool {
	return !client.IsZero() && !session.IsZero() && client.Sub(session).Abs() <= 30*time.Minute
}

// Authorization returns a session only for one compatible identity. A conflicting
// candidate is evidence of uncertainty, never proof that a session is absent.
func (v *ClientView) Authorization() (*AuthSession, SessionStatus) {
	if v.SessionStatus != "" && v.SessionStatus != SessionUnique {
		return nil, v.SessionStatus
	}
	matches := v.MatchingSessions()
	switch len(matches) {
	case 0:
		if len(v.Sessions) != 0 {
			return nil, SessionConflict
		}
		return nil, SessionAbsent
	case 1:
		return matches[0], SessionUnique
	default:
		return nil, SessionAmbiguous
	}
}

// Session returns the session for this association only if unambiguous.
func (v *ClientView) Session() (*AuthSession, bool) {
	a, status := v.Authorization()
	return a, status == SessionUnique
}

func (v *ClientView) sessionStatus(s *Snapshot) SessionStatus {
	a, status := v.Authorization()
	kind, required := v.Access.Authenticator()
	if a != nil {
		kind = a.Kind
	} else if !required {
		return status
	}
	table := s.Dot1X
	if kind == AuthMAC {
		table = s.MAC
	}
	at, complete := s.Clients.ObservedAt, s.Clients.Status.Complete()
	if scope := s.Station; scope != nil {
		at, complete = scope.ObservedAt, scope.MAC == v.Client.MAC && scope.Association.Complete()
	}
	if !table.Status.Complete() || !complete || !SessionTimeVerified(at, table.ObservedAt) {
		return SessionUnverified
	}
	if status == SessionConflict && required {
		for _, candidate := range v.Sessions {
			if candidate != nil && candidate.Kind == kind {
				return SessionConflict
			}
		}
		return SessionAbsent
	}
	return status
}

func sameAssociation(c *Client, a *AuthSession) bool {
	return c.MAC == a.MAC && !different(c.SSID, a.SSID) && !different(c.APName, a.APName) &&
		!different(c.BSSID, a.BSSID) && !different(c.RadioID, a.RadioID) &&
		(c.Username == "" || a.Username == "" || strings.EqualFold(c.Username, a.Username)) &&
		c.IPv4State != AddressInvalid && c.IPv6State != AddressInvalid &&
		a.IPv4State != AddressInvalid && a.IPv6State != AddressInvalid &&
		!different(c.IPv4.Unmap(), a.IPv4.Unmap()) && !different(c.IPv6, a.IPv6)
}

// different reports a contradiction only when both records supplied a value.
func different[T comparable](a, b T) bool {
	var zero T
	return a != zero && b != zero && a != b
}
