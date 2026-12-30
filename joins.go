package wireless

import (
	"iter"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"
)

// Each join belongs to exactly one snapshot. The conflict indexes store
// row numbers in capture order instead of copying potentially large facts.
type snapshotJoins struct {
	serving    *ServingRadios
	stations   map[MAC]stationRows
	duplicates map[MAC][]*Client
	blocked    map[MAC][]BlockedMAC
	byMAC      map[MAC][]int
	byIP       map[netip.Addr][]int
	bss        map[MAC]*BSS
	templates  map[string]string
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
		if ip := AssociationAddress(c.IP, 32); ip.IsValid() {
			j.byIP[ip] = append(j.byIP[ip], i)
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

// A template can refine partial client telemetry, but must not change the
// authenticator of an observed association. A non-empty BSSID takes precedence
// over SSID matching whenever the BSS table was requested.
func (j *snapshotJoins) admission(s *Snapshot, v *ClientView) {
	if s.Configuration.Status == evidence.StatusNotRequested {
		return
	}
	v.AdmissionGap = DimensionConfiguration
	cfg, ok := s.Config()
	c := v.Client
	at, complete := s.associationEvidence(c)
	if !ok || !s.Configuration.Status.Complete() || !complete || !SessionTimeVerified(at, s.Configuration.ObservedAt) {
		return
	}
	v.Config = cfg
	name := j.templates[c.SSID]
	var b *BSS
	if !c.BSSID.IsZero() && s.BSS.Status != evidence.StatusNotRequested {
		v.AdmissionGap = DimensionBSS
		b = j.bss[c.BSSID]
		if !s.BSS.Status.Complete() || !SessionTimeVerified(at, s.BSS.ObservedAt) ||
			!SessionTimeVerified(s.BSS.ObservedAt, s.Configuration.ObservedAt) ||
			b == nil || !b.BSSID.Unicast() || different(b.APName, c.APName) ||
			different(b.RadioID, c.RadioID) || different(b.SSID, c.SSID) || b.Template == "" {
			return
		}
		name = b.Template
	}
	v.AdmissionGap = DimensionConfiguration
	t, ok := cfg.Templates[name]
	if !ok || name == "" || t.Name != name || !t.Enabled || t.Disabled || different(t.SSID, c.SSID) || !compatibleAccess(t, c.AKM, c.UserAuth) {
		return
	}
	if b != nil && (different(b.SSID, t.SSID) || !compatibleAccess(t, b.AKM, b.UserAuth)) {
		return
	}
	v.Template = &t
	v.AdmissionGap = ""
	if v.Access == AccessMAC || v.Access == AccessUnknown || v.Access == AccessOpen ||
		v.Access == AccessPSKMAC && t.Access() == AccessPSKMACPortal {
		if a := t.Access(); a != AccessUnknown {
			v.Access = a
		}
	}
}

func compatibleAccess(t ServiceTemplate, akm, auth string) bool {
	key, mode := normalizeAKM(akm), normalizeUserAuth(auth)
	if akm != "" && key == "" || auth != "" && mode == "" || different(normalizeAKM(t.AKM), key) || different(normalizeUserAuth(t.ClientSecurity), mode) {
		return false
	}
	configured, observed := t.Access(), classifyAccess(key, mode, false)
	if observed == AccessUnknown || configured == AccessUnknown || configured == observed {
		return true
	}
	// The controller reports MAC before it discloses the link security or
	// a portal redirect. Those refinements do not select another authenticator.
	if configured == AccessPSKMACPortal {
		return observed == AccessPSKMAC || observed == AccessMAC
	}
	return observed == AccessMAC && (configured == AccessPSKMAC || configured == AccessMACPortal) ||
		observed == AccessOpen && configured == AccessPortal
}

func (j *snapshotJoins) conflicts(rows []IPConflict, c *Client) []IPConflict {
	mac := j.byMAC[c.MAC]
	var ip []int
	if len(j.byIP) != 0 && c.IPv4Status() == AddressPresent {
		ip = j.byIP[c.IPv4.Unmap()]
	}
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
	next     *association
}

// APDetail attaches each station and BSS only to the unique AP that
// served it on the same controller. Conflicting AP claims stay visible.
type APDetail struct {
	APView
	BSS     []BSS        `json:"bss"`
	Clients []ClientView `json:"clients"`
}

// FindAPs returns details in inventory order. A mirrored AP contributes a
// second detail only for distinct associations on its reporting controller
// or a conflicting local identity. Neither clients nor BSSs change owners.
func (ix *Index) FindAPs(q Query) []APDetail {
	var out []APDetail
	raw := ix.Physical()
	// A radio identifier may be visible only on the backup. That query
	// still needs its local associations, even if they are mirrored.
	paired := make(map[*AccessPoint]bool)
	for i, s := range ix.snapshots {
		views := raw.matchAPs(i, q)
		if len(views) == 0 {
			continue
		}
		out = slices.Grow(out, len(views))
		selected := make(map[string]int, len(views))
		for _, v := range views {
			detail := APDetail{APView: v}
			if !v.APConflict {
				selected[v.AP.Name] = len(out)
				if primary := ix.tunnels.APPrimary(v.AP); primary != nil && q.matchesAP(primary) {
					paired[v.AP] = true
				} else if v.Clients > 0 {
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
			if n, ok := selected[c.APName]; ok && !(paired[out[n].AP] && ix.tunnels.ClientReplica(c)) {
				out[n].Clients = append(out[n].Clients, ix.clientView(i, c))
			}
		}
	}
	return slices.DeleteFunc(out, func(d APDetail) bool {
		return paired[d.AP] && len(d.Clients) == 0
	})
}

// ClientsOn iterates physical stations of the requested controller,
// including rows suppressed in a fleet view.
func (ix *Index) ClientsOn(host string) iter.Seq[ClientView] {
	raw := ix.Physical()
	return raw.viewsOn(&host, raw.clientView)
}

// Associations iterates serving radio views on all controllers without
// joining authentication, configuration or conflict history.
func (ix *Index) Associations() iter.Seq[ClientView] {
	return ix.viewsOn(nil, ix.associationView)
}

// AssociationsOn iterates only the physical controller, station and serving radio
// evidence (AP, APConflict, Radio and RadioLoad) for one controller.
// Use ClientsOn for authentication, policy and conflict history.
func (ix *Index) AssociationsOn(host string) iter.Seq[ClientView] {
	raw := ix.Physical()
	return raw.viewsOn(&host, raw.associationView)
}

func (ix *Index) viewsOn(host *string, view func(int, *Client) ClientView) iter.Seq[ClientView] {
	return func(yield func(ClientView) bool) {
		for i, s := range ix.snapshots {
			if host != nil && s.Controller.Host != *host {
				continue
			}
			for j := range s.Clients.Facts {
				c := &s.Clients.Facts[j]
				if !ix.tunnels.ClientReplica(c) && !yield(view(i, c)) {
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
		ip := AssociationAddress(addr, 32)
		if !ip.IsValid() {
			return
		}
		for a := ix.byIP[ip.As4()]; a != nil; a = a.next {
			if !ix.tunnels.ClientReplica(a.client) && !yield(ix.snapshots[a.snapshot].Controller, a.client) {
				return
			}
		}
	}
}

// A full MAC directly indexes station and conflict records. AP inventory
// can also match an exact name or serial, a hardware MAC or a BSSID.
func (ix *Index) findMAC(q Query, r *Result) {
	for i, s := range ix.snapshots {
		r.APs = append(r.APs, ix.matchAPs(i, q)...)
		if q.mac.IsZero() {
			continue // A literal inventory label, never a station identity.
		}
		j := &ix.joins[i]
		rows := j.stations[q.mac]
		var attached *AuthSession
		if rows.client != nil {
			v := ix.clientView(i, rows.client)
			if !ix.tunnels.ClientReplica(rows.client) {
				r.Clients = append(r.Clients, v)
			}
			attached, _ = v.Session()
			for _, c := range j.duplicates[q.mac] {
				r.Clients = append(r.Clients, ix.clientView(i, c))
			}
		}
		for _, a := range rows.sessions {
			if a != attached {
				r.Sessions = append(r.Sessions, SessionView{Controller: s.Controller, Session: a})
			}
		}
		for _, n := range j.byMAC[q.mac] {
			r.Conflicts = append(r.Conflicts, ConflictView{Controller: s.Controller, Conflict: s.Conflicts.Facts[n]})
		}
		for _, b := range j.blocked[q.mac] {
			r.Blocked = append(r.Blocked, BlockedView{Controller: s.Controller, Entry: b})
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
	case AccessPSKMAC, AccessMAC, AccessMACPortal, AccessPSKMACPortal:
		return AuthMAC, true
	case AccessUnknown, AccessPSK, AccessPortal, AccessOpen:
	}
	return "", false
}

// MatchingSessions excludes sessions from other authenticators and known
// conflicting association contexts. Sessions retains all same-MAC evidence.
func (v *ClientView) MatchingSessions() []*AuthSession {
	return slices.Collect(v.matchingSessions())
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
	if len(v.Sessions) == 0 {
		return nil, SessionAbsent
	}
	var match *AuthSession
	for a := range v.matchingSessions() {
		if match != nil {
			return nil, SessionAmbiguous
		}
		match = a
	}
	if match == nil {
		return nil, SessionConflict
	}
	return match, SessionUnique
}

// Session returns the session for this association only if unambiguous.
func (v *ClientView) Session() (*AuthSession, bool) {
	a, status := v.Authorization()
	return a, status == SessionUnique
}

func (v *ClientView) matchingSessions() iter.Seq[*AuthSession] {
	return func(yield func(*AuthSession) bool) {
		kind, required := v.Access.Authenticator()
		if !required && v.Access != AccessUnknown {
			return
		}
		for _, a := range v.Sessions {
			if a != nil && (!required || a.Kind == kind) && sameAssociation(v.Client, a) && !yield(a) {
				return
			}
		}
	}
}

// Peer collection can fail even when a targeted association was verified.
func (s *Snapshot) associationEvidence(c *Client) (time.Time, bool) {
	if scope := s.Station; scope != nil {
		return scope.ObservedAt, scope.MAC == c.MAC && scope.Association.Complete()
	}
	return s.Clients.ObservedAt, s.Clients.Status.Complete()
}

// A template used to infer the authenticator must also be close to the
// authentication table itself. A direct association does not rely on it.
func (v *ClientView) inferredAt(s *Snapshot, at time.Time) bool {
	if _, direct := v.Client.Access().Authenticator(); direct || v.Template == nil {
		return true
	}
	if !SessionTimeVerified(s.Configuration.ObservedAt, at) {
		return false
	}
	return v.Client.BSSID.IsZero() || s.BSS.Status == evidence.StatusNotRequested || SessionTimeVerified(s.BSS.ObservedAt, at)
}

// The table timestamp does not replace an individual session's receipt.
// When present all three clocks must fit inside one comparison window.
func (s *Snapshot) sessionVerified(a *AuthSession) bool {
	table := s.Dot1X
	if a.Kind == AuthMAC {
		table = s.MAC
	}
	at := s.Clients.ObservedAt
	if !s.Clients.Status.Complete() || !table.Status.Complete() || !SessionTimeVerified(at, table.ObservedAt) {
		return false
	}
	return sessionRowAligned(at, table.ObservedAt, a.ObservedAt)
}

func sessionRowAligned(client, table, row time.Time) bool {
	return row.IsZero() || SessionTimeVerified(client, row) && SessionTimeVerified(table, row)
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
	at, complete := s.associationEvidence(v.Client)
	if a != nil && !a.ObservedAt.IsZero() && (!sessionRowAligned(at, table.ObservedAt, a.ObservedAt) || !v.inferredAt(s, a.ObservedAt)) {
		return SessionUnverified
	}
	if !kind.Valid() || !table.Status.Complete() || !complete || !SessionTimeVerified(at, table.ObservedAt) || !v.inferredAt(s, table.ObservedAt) {
		return SessionUnverified
	}
	if status == SessionConflict && required {
		for _, candidate := range v.Sessions {
			if candidate != nil && candidate.Kind == kind {
				return SessionConflict
			}
		}
		status = SessionAbsent
	}
	// A contradictory admission path cannot prove an expected session
	// is absent. A directly observed matching session remains usable.
	if status == SessionAbsent && required && v.AdmissionGap != "" {
		return SessionUnverified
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
