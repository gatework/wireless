package wireless

import (
	"iter"
	"net/netip"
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
	snapshots []*Snapshot
	stations  map[stationKey]stationRows
	blocked   map[stationKey][]BlockedMAC
	serving   []*ServingRadios
	byMAC     map[MAC][]int
	joins     []snapshotJoins
	byIP      map[netip.Addr][]association
}

// RadioLoad is the client side of one radio's load.
type RadioLoad struct {
	Clients int `json:"clients"`
	// RxKbps and TxKbps sum the clients' measured throughput.
	RxKbps float64 `json:"rx_kbps"`
	TxKbps float64 `json:"tx_kbps"`
}

type stationKey struct {
	snapshot int
	mac      MAC
}

// Keep the original rows in capture order. A MAC may be repeated even on
// one controller. Never pick an arbitrary association as the session owner.
type stationRows struct {
	client     *Client
	duplicates []*Client
	sessions   []*AuthSession
}

// NewIndex indexes snapshots in the given order, which is also the order
// of every result. Nil snapshots are skipped.
func NewIndex(snapshots ...*Snapshot) *Index {
	clients := 0
	for _, s := range snapshots {
		if s != nil {
			clients += len(s.Clients.Facts)
		}
	}
	ix := &Index{
		stations: make(map[stationKey]stationRows, clients),
		blocked:  map[stationKey][]BlockedMAC{},
		byMAC:    make(map[MAC][]int, clients),
		byIP:     map[netip.Addr][]association{},
	}
	for _, s := range snapshots {
		if s != nil {
			ix.add(s)
		}
	}
	return ix
}

// Snapshots returns the indexed snapshots in order.
func (ix *Index) Snapshots() []*Snapshot { return slices.Clone(ix.snapshots) }

// Find returns everything the query matches on every controller.
func (ix *Index) Find(q Query) Result {
	r := Result{Clients: []ClientView{}, Sessions: []SessionView{}, APs: []APView{}, Conflicts: []ConflictView{}, Blocked: []BlockedView{}}
	if m, ok := q.MAC(); ok {
		if !m.IsZero() {
			ix.findMAC(q, &r)
		}
		return r
	}
	for i, s := range ix.snapshots {
		seen := map[*AuthSession]bool{}
		for j := range s.Clients.Facts {
			c := &s.Clients.Facts[j]
			direct := q.MatchClient(*c)
			if !direct && !slices.ContainsFunc(ix.stations[stationKey{i, c.MAC}].sessions, q.MatchSession) {
				continue
			}
			v := ix.clientView(i, c)
			a, ok := v.Session()
			if direct || ok && q.MatchSession(a) {
				r.Clients = append(r.Clients, v)
				if ok {
					seen[a] = true
				}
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
				if !yield(ix.apView(i, &s.AccessPoints.Facts[j])) {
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
		rows := ix.stations[stationKey{i, client.MAC}]
		if rows.client == client || slices.Contains(rows.duplicates, client) {
			return ix.snapshots[i], true
		}
	}
	return nil, false
}

// Snapshot returns a snapshot only when host identifies one controller.
func (ix *Index) Snapshot(host string) (*Snapshot, bool) {
	var found *Snapshot
	for _, s := range ix.snapshots {
		if s.Controller.Host == host {
			if found != nil {
				return nil, false
			}
			found = s
		}
	}
	return found, found != nil
}

// Controllers returns every controller that reports a client with MAC m,
// in index order.
func (ix *Index) Controllers(m MAC) []Controller {
	out := make([]Controller, 0, len(ix.byMAC[m]))
	for _, i := range ix.byMAC[m] {
		out = append(out, ix.snapshots[i].Controller)
	}
	return out
}

// RadioLoad returns the client load of one radio on the controller at
// host.
func (ix *Index) RadioLoad(host, ap string, radio int) RadioLoad {
	for i, s := range ix.snapshots {
		if s.Controller.Host == host && s.radioLoadKnown() {
			load, _ := ix.serving[i].Load(ap, radio)
			return load
		}
	}
	return RadioLoad{}
}

// ClientLinks joins the clients of one indexed snapshot with their serving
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

func (ix *Index) add(s *Snapshot) {
	i := len(ix.snapshots)
	ix.snapshots = append(ix.snapshots, s)
	ix.joins = append(ix.joins, buildJoins(s))
	for _, list := range [][]AuthSession{s.Dot1X.Facts, s.MAC.Facts} {
		for j := range list {
			if list[j].MAC.IsZero() {
				continue
			}
			k := stationKey{i, list[j].MAC}
			rows := ix.stations[k]
			rows.sessions = append(rows.sessions, &list[j])
			ix.stations[k] = rows
		}
	}
	for _, b := range s.Blocked.Facts {
		if b.MAC.IsZero() {
			continue
		}
		k := stationKey{i, b.MAC}
		ix.blocked[k] = append(ix.blocked[k], b)
	}
	radios := NewServingRadios(s.AccessPoints.Facts)
	ix.serving = append(ix.serving, radios)
	for j := range s.Clients.Facts {
		c := &s.Clients.Facts[j]
		if c.IPv4Status() == AddressPresent {
			ip := c.IPv4.Unmap()
			ix.byIP[ip] = append(ix.byIP[ip], association{snapshot: i, client: c})
		}
		radios.Add(c)
		if c.MAC.IsZero() {
			continue
		}
		k := stationKey{i, c.MAC}
		rows := ix.stations[k]
		if rows.client == nil {
			rows.client = c
			ix.byMAC[c.MAC] = append(ix.byMAC[c.MAC], i)
		} else {
			rows.duplicates = append(rows.duplicates, c)
		}
		ix.stations[k] = rows
	}
}

func (ix *Index) associationView(i int, c *Client) ClientView {
	s := ix.snapshots[i]
	v := ClientView{Controller: s.Controller, Client: c}
	ix.serving[i].Bind(&v, s.radioLoadKnown())
	return v
}

func (ix *Index) clientLink(i int, c *Client) ClientView {
	s := ix.snapshots[i]
	rows := ix.stations[stationKey{i, c.MAC}]
	v := ix.associationView(i, c)
	v.Sessions = slices.Clone(rows.sessions)
	v.Access = c.Access()
	if cfg, ok := s.Config(); ok && s.Configuration.Status.Complete() {
		v.Config = cfg
		if t, ok := ix.joins[i].template(cfg, c); ok {
			v.Template = &t
			if v.Access == AccessMAC || v.Access == AccessUnknown || v.Access == AccessOpen {
				if a := t.Access(); a != AccessUnknown {
					v.Access = a
				}
			}
		}
	}
	if len(rows.duplicates) != 0 || c.MAC.IsZero() {
		v.SessionStatus = SessionAmbiguous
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
	v.Blocked = slices.Clone(ix.blocked[stationKey{i, c.MAC}])
	v.Conflicts = ix.joins[i].conflicts(ix.snapshots[i].Conflicts.Facts, c)
	for _, other := range ix.byMAC[c.MAC] {
		if other != i {
			v.Elsewhere = append(v.Elsewhere, ix.snapshots[other].Controller)
		}
	}
	return v
}

func (ix *Index) apView(i int, ap *AccessPoint) APView {
	r := ix.serving[i]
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
		match := q.MatchName(ap.Name) || q.MatchMAC(ap.MAC) || q.MatchAddr(ap.IP) ||
			q.Textual() && strings.EqualFold(ap.Serial, q.String())
		for _, r := range ap.Radios {
			match = match || q.hasMAC && q.MatchMAC(r.BSSID)
		}
		if match {
			out = append(out, ix.apView(i, ap))
		}
	}
	return out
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
	// RadioLoad is the load of the serving radio.
	RadioLoad RadioLoad `json:"radio_load"`
	// Sessions are the authenticator sessions for the client's MAC.
	Sessions      []*AuthSession `json:"sessions,omitempty"`
	SessionStatus SessionStatus  `json:"session_status,omitempty"`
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
