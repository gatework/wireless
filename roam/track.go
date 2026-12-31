package roam

import (
	"bytes"
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/wireless"
)

// Observation is one sighting of a station: where it was associated at a
// moment. Periodic collections produce sightings with Start unset; a
// controller's roam history produces association starts.
type Observation struct {
	At         time.Time    `json:"t"`
	Host       string       `json:"ctrl"`
	DeviceKey  string       `json:"device_key,omitempty"`
	Collection string       `json:"collection_id,omitempty"`
	SSID       string       `json:"ssid,omitempty"`
	APID       int          `json:"ap_id,omitempty"`
	BSSID      wireless.MAC `json:"bssid,omitzero"`
	// Tunnel only applies to the verified selection in this sweep.
	Tunnel TunnelEvidence `json:"-"`
	// Incomplete marks a sighting from a partial table. It cannot establish a transition.
	Incomplete bool          `json:"incomplete,omitempty"`
	MAC        wireless.MAC  `json:"mac"`
	AP         string        `json:"ap"`
	Radio      int           `json:"radio,omitempty"`
	Channel    int           `json:"ch,omitempty"`
	RSSI       int           `json:"rssi,omitempty"`
	IP         netip.Addr    `json:"ip,omitzero"`
	Online     time.Duration `json:"online,omitempty"`
	// OnlineKnown distinguishes a just-associated client from missing uptime.
	OnlineKnown bool `json:"online_known,omitempty"`
	// Start marks At as the beginning of the association.
	Start bool `json:"start,omitempty"`
}

// TunnelEvidence records a local AP's identity and, when verified, its
// redundant controller. AP IDs are local and cannot identify an AP across ACs.
type TunnelEvidence struct {
	PeerHost string
	MAC      wireless.MAC
	Serial   string
}

// Observe turns a snapshot's clients into sightings.
func Observe(s *wireless.Snapshot) []Observation {
	out := make([]Observation, len(s.Clients.Facts))
	for i := range s.Clients.Facts {
		out[i] = ObserveClient(s, &s.Clients.Facts[i])
	}
	return out
}

// ObserveClient projects one row of s.Clients without materializing the full table.
// Like the snapshot, the returned sighting may reference the original reply.
func ObserveClient(s *wireless.Snapshot, c *wireless.Client) Observation {
	at := s.ClientTime()
	return Observation{
		At: at, Host: s.Controller.Host, MAC: c.MAC, AP: c.APName, Radio: c.RadioID,
		SSID: c.SSID, APID: c.APID, BSSID: c.BSSID, Incomplete: !s.Clients.Status.Complete(),
		Channel: c.Channel, RSSI: c.RSSI, IP: c.IPv4, Online: c.Online, OnlineKnown: c.OnlineKnown,
	}
}

// FromRoamTrack turns a controller's roam history into association
// starts, oldest first.
func FromRoamTrack(host string, mac wireless.MAC, records []wireless.RoamRecord) []Observation {
	out := make([]Observation, 0, len(records))
	for _, r := range records {
		ap := r.APName
		if ap == "" && !r.BSSID.IsZero() {
			ap = r.BSSID.H3C()
		}
		owner := host
		if r.AC.IsValid() && !r.AC.IsLoopback() && !r.AC.IsUnspecified() {
			owner = r.AC.String()
		}
		out = append(out, Observation{At: r.CreatedAt, Host: owner, MAC: mac, AP: ap, Radio: r.RadioID, Online: r.Online, Start: true})
	}
	slices.SortStableFunc(out, func(a, b Observation) int { return a.At.Compare(b.At) })
	return out
}

// EventKind is a change between two sightings.
type EventKind string

// Events.
const (
	// EventRoam moved to another AP on the same controller.
	EventRoam EventKind = "roam"
	// EventInterAC moved to another controller.
	EventInterAC EventKind = "inter_ac_roam"
	// EventReassoc reassociated to the same AP: its association time
	// restarted between the sightings.
	EventReassoc EventKind = "reassoc"
)

// Event is one detected change.
type Event struct {
	Kind EventKind `json:"kind"`
	// At is when it happened, as precisely as the sightings allow.
	At   time.Time   `json:"at"`
	From Observation `json:"from"`
	To   Observation `json:"to"`
}

// PingPong describes back-and-forth roaming.
type PingPong struct {
	// APs are the APs involved, in first-visit order.
	APs []string `json:"aps"`
	// Bounces counts returns to an AP left within the window.
	Bounces int `json:"bounces"`
	// Fastest is the shortest A→B→A round trip seen.
	Fastest time.Duration `json:"fastest_ns"`
	// SameChannel reports that the bouncing APs share a channel.
	SameChannel bool `json:"same_channel,omitempty"`
	// Edge reports that the station sat in the marginal RSSI band on
	// both sides, the signature of overlapping cells.
	Edge bool `json:"edge,omitempty"`
}

// Track is the analysis of one station's sightings.
type Track struct {
	// ReportedBy identifies the controller that supplied its own roaming history.
	ReportedBy string       `json:"reported_by,omitempty"`
	MAC        wireless.MAC `json:"mac"`
	// Host is the controller of the latest sighting.
	Host      string        `json:"host"`
	Sightings int           `json:"sightings"`
	Span      time.Duration `json:"span_ns"`
	Events    []Event       `json:"events"`
	PingPong  *PingPong     `json:"ping_pong,omitempty"`
	// HasGaps records a failed poll during this station's sampled history.
	// Events on either side remain visible but never form a single move.
	HasGaps bool `json:"has_gaps,omitempty"`
	// Insufficient marks ambiguous identities, sparse sampling or a gap
	// without a subsequent pair of continuous, complete observations.
	Insufficient bool `json:"insufficient,omitempty"`
}

// reassocSlack absorbs clock and print skew between the controller's
// association time and the collection timestamp.
const reassocSlack = 30 * time.Second

// Analyze reads one station's sightings in any order.
func (p Params) Analyze(obs []Observation) Track {
	if !slices.IsSortedFunc(obs, byTime) {
		obs = slices.Clone(obs)
		slices.SortStableFunc(obs, byTime)
	}
	var b trackBuilder
	for _, o := range obs {
		b.add(p, o)
	}
	return b.finish(p)
}

func byTime(a, b Observation) int { return a.At.Compare(b.At) }

// Tracks groups sightings by station and analyzes each, most eventful
// first.
func (p Params) Tracks(obs []Observation) []Track {
	by := map[wireless.MAC][]Observation{}
	for _, o := range obs {
		by[o.MAC] = append(by[o.MAC], o)
	}
	out := make([]Track, 0, len(by))
	for _, list := range by {
		out = append(out, p.Analyze(list))
	}
	sortTracks(out)
	return out
}

func sortTracks(out []Track) {
	slices.SortFunc(out, func(a, b Track) int {
		return cmp.Or(cmp.Compare(bounces(b), bounces(a)), cmp.Compare(len(b.Events), len(a.Events)), bytes.Compare(a.MAC[:], b.MAC[:]))
	})
}

func bounces(t Track) int {
	if t.PingPong == nil {
		return 0
	}
	return t.PingPong.Bounces
}

// ContinuityGap explains why adjacent samples of the same station cannot
// prove a move. A takeover is a possibility, never a confirmed disconnect.
func (p Params) ContinuityGap(a, b Observation) string {
	switch {
	case hardwareChanged(a, b):
		return "ap_hardware_changed"
	case !a.Start && !b.Start && b.At.Sub(a.At) > p.Window:
		return "sampling_window_exceeded"
	case possibleTakeover(a, b):
		return "possible_controller_takeover"
	default:
		return ""
	}
}

// Continuous reports whether two sightings can describe one uninterrupted
// association chain. Controller-reported starts have their own timeline.
func (p Params) Continuous(a, b Observation) bool {
	if a.MAC.IsZero() || a.MAC != b.MAC || a.At.IsZero() || b.At.IsZero() || !b.At.After(a.At) {
		return false
	}
	if a.Start != b.Start || a.Incomplete || b.Incomplete || a.Host == "" || b.Host == "" || a.AP == "" || b.AP == "" {
		return false
	}
	if !b.Start && a.SSID != b.SSID {
		return false
	}
	if p.ContinuityGap(a, b) != "" {
		return false
	}
	if a.DeviceKey != "" || b.DeviceKey != "" {
		if a.DeviceKey == "" || b.DeviceKey == "" || a.SSID == "" || (a.DeviceKey == b.DeviceKey) != (a.Host == b.Host) {
			return false
		}
	}
	return compatibleAPIDs(a, b)
}

// A controller can reassign both a name and a local AP ID. A conflict
// between two known hardware identifiers breaks the association chain.
// Across controllers a reused name alone does not identify the same AP.
func hardwareChanged(a, b Observation) bool {
	if a.Host != b.Host || a.AP != b.AP {
		return false
	}
	x, y := a.Tunnel, b.Tunnel
	return !x.MAC.IsZero() && !y.MAC.IsZero() && x.MAC != y.MAC ||
		x.Serial != "" && y.Serial != "" && x.Serial != y.Serial
}

// Either sweep may be missing the standby's inventory. One verified peer
// is enough to suspect takeover unless the other sweep contradicts it.
func possibleTakeover(a, b Observation) bool {
	x, y := a.Tunnel, b.Tunnel
	if a.Host == b.Host || a.AP != b.AP || x.PeerHost == "" && y.PeerHost == "" {
		return false
	}
	if x.PeerHost != "" && x.PeerHost != b.Host || y.PeerHost != "" && y.PeerHost != a.Host {
		return false
	}
	return (x.MAC.IsZero() || y.MAC.IsZero() || x.MAC == y.MAC) &&
		(x.Serial == "" || y.Serial == "" || x.Serial == y.Serial)
}

// An optional ID can disprove continuity only if both polls report it.
func compatibleAPIDs(a, b Observation) bool {
	if a.Host != b.Host || a.APID <= 0 || b.APID <= 0 {
		return true
	}
	return (a.AP == b.AP) == (a.APID == b.APID)
}

// Transition reports an ordered change between adjacent samples. An
// identity mismatch or evidence gap never produces an event.
func (p Params) Transition(a, b Observation) (Event, bool) {
	if !p.Continuous(a, b) {
		return Event{}, false
	}
	return event(a, b)
}

// event classifies the change between two consecutive sightings.
func event(a, b Observation) (Event, bool) {
	gap := b.At.Sub(a.At)
	at := b.At
	if !b.Start && b.Online > 0 && b.Online < gap {
		at = b.At.Add(-b.Online) // the new association began here
	}
	e := Event{At: at, From: a, To: b}
	switch {
	case b.Host != a.Host:
		e.Kind = EventInterAC
	case b.AP != a.AP:
		e.Kind = EventRoam
	case b.Start || (b.OnlineKnown || b.Online > 0) && b.Online >= 0 && b.Online < gap-reassocSlack:
		e.Kind = EventReassoc
	default:
		return Event{}, false
	}
	return e, true
}

// ClosesPingPong reports whether the newest move completes a return or
// a burst. Pass ordered roam and inter-AC events from Transition, with
// no reassociations. The caller must reset the sequence on every break in
// continuity, since polls between moves are absent from this event list.
// Only the last Burst moves are examined. The slice is read-only.
func (p Params) ClosesPingPong(moves []Event) bool {
	if p.Burst < 2 || len(moves) < 2 {
		return false
	}
	moves = moves[max(0, len(moves)-p.Burst):]
	lastReturn := 0
	for i := range moves {
		m := &moves[i]
		if m.Kind != EventRoam && m.Kind != EventInterAC {
			return false
		}
		verified, ok := p.Transition(m.From, m.To)
		if !ok || verified.Kind != m.Kind || !verified.At.Equal(m.At) {
			return false
		}
		if i == 0 {
			continue
		}
		prev := &moves[i-1]
		if !sameStop(prev.To, m.From) {
			return false
		}
		if p.returnTrip(prev, m) > 0 {
			lastReturn = i
		}
	}
	// A return already counted in this window is not a fresh burst.
	if lastReturn > 0 {
		return lastReturn == len(moves)-1
	}
	return len(p.burst(moves)) > 0
}

// The time between departure and arrival polls at one stop may exceed
// Window even though all intermediate polls were timely.
func sameStop(arrival, departure Observation) bool {
	if arrival.At.Equal(departure.At) {
		return sameSighting(arrival, departure)
	}
	sameAP := arrival.Host == departure.Host && arrival.DeviceKey == departure.DeviceKey &&
		arrival.AP == departure.AP && compatibleAPIDs(arrival, departure) && !hardwareChanged(arrival, departure)
	return sameAP && departure.At.After(arrival.At) && arrival.MAC == departure.MAC &&
		arrival.Start == departure.Start && arrival.SSID == departure.SSID
}

func (p Params) returnTrip(prev, cur *Event) time.Duration {
	if cur.To.position() != prev.From.position() || hardwareChanged(cur.To, prev.From) {
		return 0
	}
	trip := cur.At.Sub(prev.At)
	if trip <= 0 || trip > p.Window {
		return 0
	}
	return trip
}

// pingPong finds A→B→A returns within the window, or a burst of roams
// among few APs within an hour.
func (p Params) pingPong(events []Event) *PingPong {
	var moves []Event
	for _, e := range events {
		if e.Kind == EventRoam || e.Kind == EventInterAC {
			moves = append(moves, e)
		}
	}
	pp := &PingPong{}
	var involved []Event
	for i := 1; i < len(moves); i++ {
		prev, cur := &moves[i-1], &moves[i]
		if trip := p.returnTrip(prev, cur); trip > 0 {
			involved = append(involved, *prev, *cur)
			pp.Bounces++
			if pp.Fastest == 0 || trip < pp.Fastest {
				pp.Fastest = trip
			}
			pp.SameChannel = pp.SameChannel || prev.From.Channel != 0 && prev.From.Channel == prev.To.Channel
			pp.Edge = pp.Edge || p.edge(prev.From.RSSI) && p.edge(prev.To.RSSI)
		}
	}
	if pp.Bounces == 0 {
		involved = p.burst(moves)
		if len(involved) == 0 {
			return nil
		}
	}
	pp.APs = visited(involved)
	return pp
}

type location struct{ host, ap string }

// AP names can be reused after replacing an AP or a controller. A pair
// of valid moves alone is not enough to prove a return to the same AP.
type position struct {
	host, device, ap string
	id               int
}

func (o Observation) position() position {
	return position{o.Host, o.DeviceKey, o.AP, o.APID}
}

// burst examines exactly Burst adjacent moves. A longer qualifying window
// necessarily contains such a subwindow, and a later fourth AP must not
// invalidate the preceding burst.
func (p Params) burst(moves []Event) []Event {
	if p.Burst < 2 || len(moves) < p.Burst {
		return nil
	}
	// Count distinct hardware claims per named stop independently. Missing
	// identifiers are neutral, but conflicting claims cannot prove a burst.
	stations := map[position]int{}
	type claim struct {
		at     position
		mac    wireless.MAC
		serial string
	}
	counts := map[claim]int{}
	claims := map[position][2]int{}
	conflicts := 0
	adjust := func(c claim, field, delta int) {
		counts[c] += delta
		ids := claims[c.at]
		if counts[c] == 0 {
			delete(counts, c)
			if ids[field] == 2 {
				conflicts--
			}
			ids[field]--
		} else if counts[c] == 1 && delta > 0 {
			ids[field]++
			if ids[field] == 2 {
				conflicts++
			}
		}
		if ids == [2]int{} {
			delete(claims, c.at)
		} else {
			claims[c.at] = ids
		}
	}
	add := func(o Observation, delta int) {
		k := o.position()
		if !o.Tunnel.MAC.IsZero() {
			adjust(claim{at: k, mac: o.Tunnel.MAC}, 0, delta)
		}
		if o.Tunnel.Serial != "" {
			adjust(claim{at: k, serial: o.Tunnel.Serial}, 1, delta)
		}
		stations[k] += delta
		if stations[k] == 0 {
			delete(stations, k)
		}
	}
	for i, m := range moves {
		add(m.From, 1)
		add(m.To, 1)
		if i >= p.Burst {
			add(moves[i-p.Burst].From, -1)
			add(moves[i-p.Burst].To, -1)
		}
		start := i + 1 - p.Burst
		if start >= 0 && conflicts == 0 && len(stations) <= p.BurstAPs && m.At.Sub(moves[start].At) <= time.Hour {
			return moves[start : i+1]
		}
	}
	return nil
}

func (p Params) edge(rssi int) bool { return rssi >= p.EdgeLow && rssi <= p.EdgeHigh }

func visited(moves []Event) []string {
	var order []location
	hosts := map[string]string{}
	repeated := map[string]bool{}
	seen := map[location]bool{}
	for _, m := range moves {
		for _, o := range []Observation{m.From, m.To} {
			key := location{o.Host, o.AP}
			if seen[key] {
				continue
			}
			seen[key] = true
			order = append(order, key)
			if host, ok := hosts[o.AP]; ok && host != o.Host {
				repeated[o.AP] = true
			}
			hosts[o.AP] = o.Host
		}
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		name := k.ap
		if repeated[name] {
			name = k.host + "/" + name
		}
		out = append(out, name)
	}
	return out
}
