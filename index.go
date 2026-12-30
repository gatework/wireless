package wireless

import (
	"iter"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/evidence"
)

// Index joins the snapshots of many controllers so that a station can be
// located and explained across all of them: client record, serving AP and
// radio, authentication sessions, service template, blacklist entries and
// IP conflict history.
//
// Views returned by an Index borrow the indexed snapshots; callers must
// not modify them. An Index is immutable and safe for concurrent reads.
type Index struct {
	tunnels   TunnelView
	snapshots []*Snapshot
	joins     []snapshotJoins
	byHost    map[string]int // repeated addresses map to -1
	byMAC     map[MAC][]int  // snapshots with a client or session, in capture order
	byIP      map[[4]byte]*association
}

// RadioLoad is the client side of one radio's load.
type RadioLoad struct {
	Clients int `json:"clients"`
	// RxKbps and TxKbps sum the clients' measured throughput.
	RxKbps float64 `json:"rx_kbps"`
	TxKbps float64 `json:"tx_kbps"`
}

// Keep the original rows in capture order. A MAC may be repeated even on
// one controller. Never pick an arbitrary association as the session owner.
type stationRows struct {
	client    *Client
	sessions  []*AuthSession
	wrongKind bool // a session contradicts its source table
}

// NewIndex indexes snapshots in the given order, which is also the order
// of every result. Nil snapshots are skipped. The index borrows the
// snapshots and their nested data for its lifetime. Keep them read-only.
func NewIndex(snapshots ...*Snapshot) *Index {
	clients := 0
	for _, s := range snapshots {
		if s != nil {
			clients += len(s.Clients.Facts)
		}
	}
	ix := &Index{
		snapshots: make([]*Snapshot, 0, len(snapshots)),
		joins:     make([]snapshotJoins, 0, len(snapshots)),
		byHost:    make(map[string]int, len(snapshots)),
		byMAC:     make(map[MAC][]int, clients),
	}
	for _, s := range snapshots {
		if s != nil {
			ix.add(s)
		}
	}
	ix.indexAddresses()
	return ix
}

// Snapshots returns the indexed snapshots in order.
func (ix *Index) Snapshots() []*Snapshot { return slices.Clone(ix.snapshots) }

// Find returns everything the query matches on every controller.
func (ix *Index) Find(q Query) Result {
	r := Result{Clients: []ClientView{}, Sessions: []SessionView{}, APs: []APView{}, Conflicts: []ConflictView{}, Blocked: []BlockedView{}}
	if q.hasMAC {
		ix.findMAC(q, &r)
		return r
	}
	for i, s := range ix.snapshots {
		seen := map[*AuthSession]bool{}
		for j := range s.Clients.Facts {
			c := &s.Clients.Facts[j]
			direct := q.MatchClient(*c)
			if !direct && !slices.ContainsFunc(ix.joins[i].stations[c.MAC].sessions, q.MatchSession) {
				continue
			}
			v := ix.clientView(i, c)
			a, ok := v.Session()
			if !direct && (!ok || !q.MatchSession(a)) {
				continue
			}
			replica := ix.tunnels.ClientReplica(c)
			if !replica {
				r.Clients = append(r.Clients, v)
			}
			// A session-only username match can be unique to the standby.
			// Keep it as separate evidence if no client row is shown here.
			if ok && (direct || !replica) {
				seen[a] = true
			}
		}
		r.Sessions = append(r.Sessions, ix.orphanSessions(i, q, seen)...)
		r.APs = append(r.APs, ix.matchAPs(i, q)...)
		r.Conflicts = append(r.Conflicts, matchConflicts(s, q)...)
		for _, b := range s.Blocked.Facts {
			if q.MatchMAC(b.MAC) {
				r.Blocked = append(r.Blocked, BlockedView{Controller: s.Controller, Entry: b})
			}
		}
	}
	return r
}

// Clients iterates the view of every client on every controller.
func (ix *Index) Clients() iter.Seq[ClientView] {
	return ix.viewsOn(nil, ix.clientView)
}

// AccessPoints iterates the view of every AP on every controller.
func (ix *Index) AccessPoints() iter.Seq[APView] {
	return func(yield func(APView) bool) {
		for i, s := range ix.snapshots {
			for j := range s.AccessPoints.Facts {
				ap := &s.AccessPoints.Facts[j]
				if !ix.tunnels.APReplica(ap) && !yield(ix.apView(i, ap)) {
					return
				}
			}
		}
	}
}

// ClientSnapshot locates the actual table that supplied a borrowed client,
// including repeated station identities and controllers sharing an address.
func (ix *Index) ClientSnapshot(client *Client) (*Snapshot, bool) {
	if client == nil {
		return nil, false
	}
	for _, i := range ix.byMAC[client.MAC] {
		rows := ix.joins[i].stations[client.MAC]
		if rows.client == client || slices.Contains(ix.joins[i].duplicates[client.MAC], client) {
			return ix.snapshots[i], true
		}
	}
	return nil, false
}

// Snapshot returns a snapshot only when host identifies one controller.
func (ix *Index) Snapshot(host string) (*Snapshot, bool) {
	i, found := ix.byHost[host]
	if !found || i < 0 {
		return nil, false
	}
	return ix.snapshots[i], true
}

// Controllers returns every controller that reports a client with MAC m,
// in index order.
func (ix *Index) Controllers(m MAC) []Controller {
	return ix.controllers(m, ix.tunnels)
}

// RadioLoad returns the client load of one radio on the controller at
// host. An ambiguous host cannot supply a load.
func (ix *Index) RadioLoad(host, ap string, radio int) RadioLoad {
	i, ok := ix.byHost[host]
	if !ok || i < 0 || !ix.snapshots[i].radioLoadKnown() {
		return RadioLoad{}
	}
	load, _ := ix.joins[i].serving.Load(ap, radio)
	return load
}

// ClientLinks joins the physical clients of one indexed snapshot with their serving
// AP, radio load, template and authentication evidence in table order.
// It omits the authentication chain, block list, conflicts and observations
// on other controllers, which can be large and are irrelevant to link checks.
// Snapshots are matched by pointer so separate sweeps of one host stay apart.
func (ix *Index) ClientLinks(snapshot *Snapshot) []ClientView {
	for i, s := range ix.snapshots {
		if s != snapshot {
			continue
		}
		links := make([]ClientView, len(s.Clients.Facts))
		for j := range s.Clients.Facts {
			links[j] = ix.clientLink(i, &s.Clients.Facts[j])
		}
		return links
	}
	return nil
}

func (s *Snapshot) radioLoadKnown() bool {
	return s.Clients.Status == evidence.StatusComplete && (s.Station == nil || s.Station.Peers.Complete())
}

func (ix *Index) controllers(m MAC, view TunnelView) []Controller {
	out := make([]Controller, 0, len(ix.byMAC[m]))
	for _, i := range ix.byMAC[m] {
		if c := ix.joins[i].stations[m].client; c != nil && !view.ClientReplica(c) {
			out = append(out, ix.snapshots[i].Controller)
		}
	}
	return out
}

func (ix *Index) add(s *Snapshot) {
	i := len(ix.snapshots)
	host := s.Controller.Host
	if _, exists := ix.byHost[host]; exists {
		ix.byHost[host] = -1
	} else {
		ix.byHost[host] = i
	}
	ix.snapshots = append(ix.snapshots, s)
	j := buildJoins(s)
	j.indexStations(s)

	// All MACs first seen here can share this read-only singleton.
	// Its capacity is one, so a second controller always gets a new slice.
	here := []int{i}
	for m := range j.stations {
		if prev := ix.byMAC[m]; prev != nil {
			ix.byMAC[m] = append(prev, i)
		} else {
			ix.byMAC[m] = here
		}
	}
	ix.joins = append(ix.joins, j)
}

// Prepend owners in reverse capture order. A single backing array per
// controller keeps the common case of one owner per address inexpensive.
func (ix *Index) indexAddresses() {
	for i, s := range slices.Backward(ix.snapshots) {
		var rows []association
		for j := len(s.Clients.Facts) - 1; j >= 0; j-- {
			c := &s.Clients.Facts[j]
			if c.IPv4Status() != AddressPresent {
				continue
			}
			if rows == nil {
				rows = make([]association, j+1)
			}
			if ix.byIP == nil {
				ix.byIP = make(map[[4]byte]*association, j+1)
			}
			ip := c.IPv4.As4()
			rows[j] = association{snapshot: i, client: c, next: ix.byIP[ip]}
			ix.byIP[ip] = &rows[j]
		}
	}
}

func (j *snapshotJoins) indexStations(s *Snapshot) {
	j.serving = NewServingRadios(s.AccessPoints.Facts)
	j.stations = make(map[MAC]stationRows, max(len(s.Clients.Facts), len(s.Dot1X.Facts)+len(s.MAC.Facts)))
	j.addSessions(s.Dot1X.Facts, AuthDot1X)
	j.addSessions(s.MAC.Facts, AuthMAC)
	for i := range s.Clients.Facts {
		c := &s.Clients.Facts[i]
		j.serving.Add(c)
		if c.MAC.IsZero() {
			continue
		}
		rows := j.stations[c.MAC]
		if rows.client != nil {
			if j.duplicates == nil {
				j.duplicates = make(map[MAC][]*Client)
			}
			j.duplicates[c.MAC] = append(j.duplicates[c.MAC], c)
			continue
		}
		rows.client = c
		j.stations[c.MAC] = rows
	}
	if len(s.Blocked.Facts) > 0 {
		j.blocked = make(map[MAC][]BlockedMAC, len(s.Blocked.Facts))
	}
	for _, b := range s.Blocked.Facts {
		if !b.MAC.IsZero() {
			j.blocked[b.MAC] = append(j.blocked[b.MAC], b)
		}
	}
}

func (j *snapshotJoins) addSessions(list []AuthSession, kind AuthKind) {
	// One allocation for the common one-session-per-MAC case. Cap each
	// slice at its own row so appending a duplicate cannot overwrite a peer.
	refs := make([]*AuthSession, len(list))
	for i := range list {
		a := &list[i]
		if a.MAC.IsZero() {
			continue
		}
		rows := j.stations[a.MAC]
		rows.wrongKind = rows.wrongKind || a.Kind != kind
		if len(rows.sessions) == 0 {
			refs[i] = a
			rows.sessions = refs[i : i+1 : i+1]
		} else {
			rows.sessions = append(rows.sessions, a)
		}
		j.stations[a.MAC] = rows
	}
}

func (ix *Index) associationView(i int, c *Client) ClientView {
	s := ix.snapshots[i]
	v := ClientView{Controller: s.Controller, Client: c}
	ix.joins[i].serving.Bind(&v, s.radioLoadKnown())
	if v.AP != nil && v.AP.Running() && s.AccessPoints.Status.Complete() {
		at, complete := s.associationEvidence(c)
		v.APVerified = complete && SessionTimeVerified(at, s.AccessPoints.ObservedAt)
	}
	return v
}

func (ix *Index) clientLink(i int, c *Client) ClientView {
	s := ix.snapshots[i]
	rows := ix.joins[i].stations[c.MAC]
	v := ix.associationView(i, c)
	v.Sessions = slices.Clone(rows.sessions)
	v.Access = c.Access()
	ix.joins[i].admission(s, &v)
	if len(ix.joins[i].duplicates[c.MAC]) != 0 || c.MAC.IsZero() {
		v.SessionStatus = SessionAmbiguous
	} else if rows.wrongKind {
		v.SessionStatus = SessionUnverified
	} else {
		v.SessionStatus = v.sessionStatus(s)
	}
	return v
}

func (ix *Index) clientView(i int, c *Client) ClientView {
	v := ix.clientLink(i, c)
	if v.Template != nil {
		v.Chain = v.Config.Chain(*v.Template)
	}
	v.Blocked = slices.Clone(ix.joins[i].blocked[c.MAC])
	v.Conflicts = ix.joins[i].conflicts(ix.snapshots[i].Conflicts.Facts, c)
	for _, other := range ix.byMAC[c.MAC] {
		peer := ix.joins[other].stations[c.MAC].client
		if other != i && peer != nil && !ix.tunnels.ClientReplica(peer) {
			v.Elsewhere = append(v.Elsewhere, ix.snapshots[other].Controller)
		}
	}
	return v
}

func (ix *Index) apView(i int, ap *AccessPoint) APView {
	r := ix.joins[i].serving
	v := APView{Controller: ix.snapshots[i].Controller, AP: ap, APConflict: r.conflict[ap.Name]}
	if !v.APConflict {
		v.Clients = r.clients[ap.Name]
	}
	return v
}

func (ix *Index) orphanSessions(i int, q Query, associated map[*AuthSession]bool) []SessionView {
	s := ix.snapshots[i]
	var out []SessionView
	for _, list := range [][]AuthSession{s.Dot1X.Facts, s.MAC.Facts} {
		for j := range list {
			a := &list[j]
			if associated[a] {
				continue
			}
			if q.MatchSession(a) {
				out = append(out, SessionView{Controller: s.Controller, Session: a})
			}
		}
	}
	return out
}

func (ix *Index) matchAPs(i int, q Query) []APView {
	s := ix.snapshots[i]
	var out []APView
	for j := range s.AccessPoints.Facts {
		ap := &s.AccessPoints.Facts[j]
		// A radio or address can be reported by just one end. Suppress
		// the replica only if its counterpart also answers this query.
		primary := ix.tunnels.APPrimary(ap)
		if q.matchesAP(ap) && (primary == nil || !q.matchesAP(primary)) {
			out = append(out, ix.apView(i, ap))
		}
	}
	return out
}

func (q Query) matchesAP(ap *AccessPoint) bool {
	// APs can be registered under a name or serial that parses as an
	// address. Match that literal exactly without broadening user lookups.
	if q.MatchName(ap.Name) || q.MatchMAC(ap.MAC) || q.MatchAddr(ap.IP) {
		return true
	}
	if q.text != "" && (strings.EqualFold(ap.Serial, q.text) || !q.Textual() && strings.EqualFold(ap.Name, q.text)) {
		return true
	}
	return q.hasMAC && slices.ContainsFunc(ap.Radios, func(r Radio) bool { return q.MatchMAC(r.BSSID) })
}

func matchConflicts(s *Snapshot, q Query) []ConflictView {
	if q.Textual() && q.pattern.digits == "" {
		return nil
	}
	var out []ConflictView
	for _, c := range s.Conflicts.Facts {
		if q.MatchAddr(c.IP) || q.MatchMAC(c.NewMAC) || q.MatchMAC(c.OldMAC) {
			out = append(out, ConflictView{Controller: s.Controller, Conflict: c})
		}
	}
	return out
}

// Result is everything one query matched.
type Result struct {
	Clients   []ClientView   `json:"clients"`
	Sessions  []SessionView  `json:"sessions"`
	APs       []APView       `json:"access_points"`
	Conflicts []ConflictView `json:"conflicts"`
	Blocked   []BlockedView  `json:"blocked"`
}

// Empty reports whether nothing matched.
func (r Result) Empty() bool {
	return len(r.Clients)+len(r.Sessions)+len(r.APs)+len(r.Conflicts)+len(r.Blocked) == 0
}

// ClientView is one client joined with everything that explains it.
type ClientView struct {
	Controller Controller   `json:"controller"`
	Client     *Client      `json:"client"`
	AP         *AccessPoint `json:"-"`
	APConflict bool         `json:"ap_conflict,omitempty"`
	Radio      *Radio       `json:"radio,omitempty"`
	// APVerified marks a unique running AP observed close to this association
	// on complete tables. AP and Radio retain the raw candidates for lookup.
	APVerified bool `json:"-"`
	// RadioLoad is the load of the serving radio.
	RadioLoad RadioLoad `json:"radio_load"`
	// Sessions are the authenticator sessions for the client's MAC.
	Sessions      []*AuthSession `json:"sessions,omitempty"`
	SessionStatus SessionStatus  `json:"session_status,omitempty"`
	// AdmissionGap identifies an observation that could not establish the
	// serving template. The station's own access fields remain independent.
	AdmissionGap evidence.Dimension `json:"-"`
	// Config is the controller configuration, for policy lookups.
	Config *Configuration `json:"-"`
	// Template is the service template serving the client's SSID.
	Template *ServiceTemplate `json:"template,omitempty"`
	Chain    AuthChain        `json:"chain,omitzero"`
	Access   AccessMethod     `json:"access"`
	Blocked  []BlockedMAC     `json:"blocked,omitempty"`
	// Conflicts are IP conflict entries involving the client's MAC or IP.
	Conflicts []IPConflict `json:"conflicts,omitempty"`
	// Elsewhere lists other controllers that also report this MAC, which
	// means an inter-controller roam in progress or a duplicated address.
	Elsewhere []Controller `json:"elsewhere,omitempty"`
}

// SignalDBm estimates the client's signal from its radio's noise floor.
func (v *ClientView) SignalDBm() (int, bool) {
	if v.Radio == nil {
		return 0, false
	}
	noise, ok := v.Radio.Noise()
	if !ok {
		return 0, false
	}
	return v.Client.SignalDBm(noise)
}

// SessionView is an authenticator record without a unique corroborated
// association on the same controller.
type SessionView struct {
	Controller Controller   `json:"controller"`
	Session    *AuthSession `json:"session"`
}

// APView is one AP with its current client count.
type APView struct {
	Controller Controller   `json:"controller"`
	AP         *AccessPoint `json:"ap"`
	Clients    int          `json:"clients"`
	APConflict bool         `json:"ap_conflict,omitempty"`
}

// ConflictView is one IP conflict entry on one controller.
type ConflictView struct {
	Controller Controller `json:"controller"`
	Conflict   IPConflict `json:"conflict"`
}

// BlockedView is one blacklist entry on one controller.
type BlockedView struct {
	Controller Controller `json:"controller"`
	Entry      BlockedMAC `json:"entry"`
}
