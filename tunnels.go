package wireless

import "time"

// TunnelTotals counts observed rows before and after reconciling one sweep.
// Associations are not a count of unique people or MAC addresses.
type TunnelTotals struct {
	APRows          int `json:"ap_rows"`
	APs             int `json:"aps"`
	RunningRows     int `json:"running_rows"`
	RunningAPs      int `json:"running_aps"`
	BackupReplicas  int `json:"backup_replicas"`
	IdleReplicas    int `json:"idle_replicas"`
	UnpairedBackups int `json:"unpaired_backups"`
	ClientRows      int `json:"client_rows"`
	Associations    int `json:"associations"`
	ClientReplicas  int `json:"client_replicas"`
}

// TunnelView borrows the rows of a single authorized sweep. A zero value
// retains every row. Only read projections may suppress replicas. Collection,
// physical evidence and change planning always retain both controllers.
type TunnelView struct {
	aps       map[*AccessPoint]*AccessPoint
	peers     map[*AccessPoint]string
	conflicts map[*AccessPoint]*AccessPoint
	clients   map[*Client]*Client
	totals    TunnelTotals
}

// Totals reports counts for the supplied scope, including unresolved backups.
func (v TunnelView) Totals() TunnelTotals { return v.totals }

// APReplica identifies a redundant AP row by its original address.
func (v TunnelView) APReplica(ap *AccessPoint) bool { return v.APPrimary(ap) != nil }

// APPrimary returns the retained AP for a redundant row, or nil for any
// other row. For idle registrations this is a display choice only.
func (v TunnelView) APPrimary(ap *AccessPoint) *AccessPoint { return v.aps[ap] }

// APMirrored reports whether either end of a running master/backup pair
// was corroborated. Idle registrations cannot establish a role switch.
func (v TunnelView) APMirrored(ap *AccessPoint) bool { return v.PeerHost(ap) != "" }

// PeerHost identifies the opposite end of a confirmed running pair.
// An idle registration or an unpaired tunnel has no known peer.
func (v TunnelView) PeerHost(ap *AccessPoint) string { return v.peers[ap] }

// RoleConflict returns the other observation when the same running AP has
// two master or two backup claims in a verified sweep. This does not prove
// a controller-wide role or failover. Neither observation is suppressed.
func (v TunnelView) RoleConflict(ap *AccessPoint) *AccessPoint { return v.conflicts[ap] }

// ClientReplica identifies a corroborated backup association in the original table.
func (v TunnelView) ClientReplica(c *Client) bool { return v.clients[c] != nil }

// TunnelWindow bounds the span of one pairing. The wider session join
// window is unsuitable for deciding which side was active during a handoff.
const TunnelWindow = 2 * time.Minute

type apClaim struct {
	s     *Snapshot
	ap    *AccessPoint
	batch string
}

type tunnelPair struct {
	left, right apClaim
}

type hostPair struct{ first, second string }

// ReconcileTunnels compares APs, never entire controllers. Supply only
// snapshots from one authorized sweep. A controller may be master for one
// AP and backup for another. Missing or competing evidence keeps both rows.
// Expected time and auxiliary space are linear in AP and station counts.
func ReconcileTunnels(snapshots []*Snapshot) TunnelView {
	return reconcile(snapshots, nil, true)
}

// TunnelSource identifies the original collection of each table. Empty
// identifiers cannot corroborate replicas, even if the timestamps coincide.
type TunnelSource struct {
	APs, Clients string
}

// ServiceView projects corroborated APs and associations without changing
// Snapshots, per-device link checks or Resolve. Pass nil only for one
// verified sweep. For a mixed cache, supply collection IDs by controller
// host. A newer station-only poll leaves the previous AP pairing usable.
func (ix *Index) ServiceView(sources map[string]TunnelSource) *Index {
	view := *ix
	view.tunnels = reconcile(ix.snapshots, sources, true)
	return &view
}

// Physical returns a read-only view of all observations in the same
// authorized scope. It reuses the indexes and never acquires new evidence.
func (ix *Index) Physical() *Index {
	view := *ix
	view.tunnels = TunnelView{}
	return &view
}

// Tunnels returns the pairing decisions behind this index. An ungrouped
// index retains every observation, including unconfirmed backups.
func (ix *Index) Tunnels() TunnelView {
	if ix.tunnels.totals.APRows != 0 || ix.tunnels.totals.ClientRows != 0 {
		return ix.tunnels
	}
	return reconcile(ix.snapshots, nil, false)
}

// Mutations are confined to the construction of one read-only view.
type tunnelBuilder struct {
	TunnelView
	sources map[string]TunnelSource
}

func reconcile(snapshots []*Snapshot, sources map[string]TunnelSource, pair bool) TunnelView {
	v := tunnelBuilder{sources: sources}
	hosts := make(map[string]int, len(snapshots))
	masters := 0
	for _, s := range snapshots {
		if s == nil {
			continue
		}
		hosts[s.Controller.Host]++
		v.totals.APRows += len(s.AccessPoints.Facts)
		v.totals.ClientRows += len(s.Clients.Facts)
		for i := range s.AccessPoints.Facts {
			ap := &s.AccessPoints.Facts[i]
			if ap.Running() {
				v.totals.RunningRows++
			}
			if ap.TunnelRole == TunnelMaster {
				masters++
			}
			if ap.TunnelRole == TunnelBackup {
				v.totals.UnpairedBackups++
			}
		}
	}
	if pair && (v.totals.UnpairedBackups > 0 || masters > 1) && len(hosts) > 1 {
		v.matchAPs(snapshots, hosts)
	}
	v.totals.APs = v.totals.APRows - len(v.aps)
	v.totals.RunningAPs = v.totals.RunningRows - v.totals.BackupReplicas
	v.totals.ClientReplicas = len(v.clients)
	v.totals.Associations = v.totals.ClientRows - len(v.clients)
	return v.TunnelView
}

func (v *tunnelBuilder) matchAPs(snapshots []*Snapshot, hosts map[string]int) {
	// Count all claims, even on incomplete controllers. A third claim
	// prevents a pair from looking unique in the selected scope.
	serials := make(map[string]int, v.totals.APRows)
	macs := make(map[MAC]int, v.totals.RunningRows)
	first := make(map[string]apClaim, v.totals.APRows)
	pairs := make([]tunnelPair, 0, v.totals.UnpairedBackups)
	for _, s := range snapshots {
		if s == nil {
			continue
		}
		host := s.Controller.Host
		batch := v.apBatch(s, hosts[host])
		for i := range s.AccessPoints.Facts {
			ap := &s.AccessPoints.Facts[i]
			if !ap.MAC.IsZero() {
				macs[ap.MAC]++
			}
			serial := ap.HardwareSerial()
			if serial == "" {
				continue
			}
			serials[serial]++
			claim := apClaim{s, ap, batch}
			switch serials[serial] {
			case 1:
				first[serial] = claim
			case 2:
				pairs = append(pairs, tunnelPair{first[serial], claim})
			}
		}
	}
	v.aps = make(map[*AccessPoint]*AccessPoint)
	v.peers = make(map[*AccessPoint]string)
	peers := make(map[hostPair]bool)
	for _, p := range pairs {
		if serials[p.left.ap.Serial] != 2 || !p.comparable() {
			continue
		}
		if !v.bindRunning(p, macs) {
			continue
		}
		peers[p.hosts()] = true
	}
	if len(peers) == 0 {
		return
	}
	for _, p := range pairs {
		if serials[p.left.ap.Serial] == 2 && peers[p.hosts()] && p.idle(macs) {
			a, b := p.left, p.right
			if a.s.Controller.Host > b.s.Controller.Host {
				a, b = b, a
			}
			v.aps[b.ap] = a.ap
			v.totals.IdleReplicas++
		}
	}
	v.matchClients(snapshots)
}

func (v *tunnelBuilder) bindRunning(p tunnelPair, macs map[MAC]int) bool {
	a, b, ok := p.running(macs)
	if !ok {
		return false
	}
	if a.ap.TunnelRole == b.ap.TunnelRole {
		if v.conflicts == nil {
			v.conflicts = make(map[*AccessPoint]*AccessPoint)
		}
		v.conflicts[a.ap], v.conflicts[b.ap] = b.ap, a.ap
		return false
	}
	v.aps[b.ap] = a.ap
	v.peers[a.ap], v.peers[b.ap] = b.s.Controller.Host, a.s.Controller.Host
	v.totals.BackupReplicas++
	v.totals.UnpairedBackups--
	return true
}

func (v *tunnelBuilder) apBatch(s *Snapshot, occurrences int) string {
	if s.Controller.Host == "" || occurrences != 1 || !s.AccessPoints.Status.Complete() ||
		len(s.AccessPoints.Issues) > 0 || s.AccessPoints.ObservedAt.IsZero() || s.AmbiguousIdentity(DimensionAccessPoints) {
		return ""
	}
	if v.sources == nil {
		return "sweep"
	}
	return v.sources[s.Controller.Host].APs
}

func (p tunnelPair) running(macs map[MAC]int) (first, second apClaim, ok bool) {
	a, b := p.left, p.right
	if a.ap.TunnelRole == TunnelBackup {
		a, b = b, a
	}
	m := a.ap.MAC
	return a, b, (a.ap.TunnelRole == TunnelMaster || a.ap.TunnelRole == TunnelBackup) &&
		(b.ap.TunnelRole == TunnelMaster || b.ap.TunnelRole == TunnelBackup) &&
		a.ap.Running() && b.ap.Running() && !m.IsZero() && m.Unicast() && m == b.ap.MAC && macs[m] == 2
}

func (p tunnelPair) comparable() bool {
	a, b := p.left, p.right
	return a.batch != "" && a.batch == b.batch && a.s.Controller.Host != b.s.Controller.Host && a.ap.Name != "" && a.ap.Name == b.ap.Name &&
		!different(a.ap.Model, b.ap.Model) &&
		a.s.AccessPoints.ObservedAt.Sub(b.s.AccessPoints.ObservedAt).Abs() <= TunnelWindow
}

func (p tunnelPair) hosts() hostPair {
	a, b := p.left.s.Controller.Host, p.right.s.Controller.Host
	return hostPair{min(a, b), max(a, b)}
}

// Idle APs have no elected tunnel. Only reconcile a shared registration
// between peers already proven by an active pair, without assigning a role.
func (p tunnelPair) idle(macs map[MAC]int) bool {
	a, b := p.left.ap, p.right.ap
	if !p.comparable() || a.State != APIdle || b.State != APIdle ||
		a.TunnelRole != TunnelIdle || b.TunnelRole != TunnelIdle || different(a.MAC, b.MAC) {
		return false
	}
	// Idle registrations may omit the hardware address on either side.
	// An address that is present must belong exclusively to this pair.
	if a.MAC.IsZero() {
		return b.MAC.IsZero() || b.MAC.Unicast() && macs[b.MAC] == 1
	}
	want := 1
	if !b.MAC.IsZero() {
		want++
	}
	return a.MAC.Unicast() && macs[a.MAC] == want
}

type clientClaim struct {
	s      *Snapshot
	ap     *AccessPoint
	client *Client
}

// Index only MACs actually seen on confirmed backup tunnels. A fleet of
// idle standby controllers needs no station map. Count competitors across
// the entire selection, including clients on unrelated or incomplete ACs.
func (v *tunnelBuilder) matchClients(snapshots []*Snapshot) {
	backups := make(map[MAC]clientClaim)
	names := make(map[*Snapshot]map[string]*AccessPoint)
	for _, s := range snapshots {
		// A point query can contradict a claim in matchPeers, but cannot
		// establish the contents of a controller-wide station table.
		if s == nil || !s.HasFullClientTable() || len(s.Clients.Facts) == 0 {
			continue
		}
		if src := v.sources[s.Controller.Host]; src.APs != src.Clients {
			continue
		}
		var aps map[string]*AccessPoint
		hasBackup := false
		for i := range s.AccessPoints.Facts {
			ap := &s.AccessPoints.Facts[i]
			if v.APMirrored(ap) {
				if aps == nil {
					aps = make(map[string]*AccessPoint)
					names[s] = aps
				}
				aps[ap.Name] = ap
				hasBackup = hasBackup || v.APReplica(ap)
			}
		}
		if hasBackup {
			for i := range s.Clients.Facts {
				c := &s.Clients.Facts[i]
				if ap := aps[c.APName]; v.APReplica(ap) && !c.MAC.IsZero() && c.MAC.Unicast() {
					backups[c.MAC] = clientClaim{s, ap, c}
				}
			}
		}
	}
	if len(backups) == 0 {
		return
	}
	v.matchPeers(snapshots, names, backups)
}

func (v *tunnelBuilder) matchPeers(snapshots []*Snapshot, names map[*Snapshot]map[string]*AccessPoint, backups map[MAC]clientClaim) {
	v.clients = make(map[*Client]*Client)
	for _, s := range snapshots {
		if s == nil {
			continue
		}
		for i := range s.Clients.Facts {
			c := &s.Clients.Facts[i]
			b, ok := backups[c.MAC]
			if !ok || b.client == c {
				continue
			}
			// A second peer or a competing observation rules out this MAC
			// permanently, regardless of which controller was visited first.
			a := clientClaim{s, names[s][c.APName], c}
			if v.clients[b.client] != nil || v.aps[b.ap] != a.ap || !a.matches(b) {
				delete(backups, c.MAC)
				delete(v.clients, b.client)
				continue
			}
			v.clients[b.client] = c
		}
	}
}

func (a clientClaim) matches(b clientClaim) bool {
	at, bt := a.s.Clients.ObservedAt, b.s.Clients.ObservedAt
	if at.IsZero() || bt.IsZero() || len(a.s.Clients.Issues) != 0 || len(b.s.Clients.Issues) != 0 {
		return false
	}
	// Check the entire four-table span, not just adjacent observations.
	first, last := at, at
	for _, t := range [...]time.Time{a.s.AccessPoints.ObservedAt, bt, b.s.AccessPoints.ObservedAt} {
		if t.Before(first) {
			first = t
		}
		if t.After(last) {
			last = t
		}
	}
	if last.Sub(first) > TunnelWindow || !a.bound() || !b.bound() {
		return false
	}
	x, y := a.client, b.client
	return x.SSID == y.SSID && x.BSSID == y.BSSID && x.RadioID == y.RadioID &&
		x.VLAN == y.VLAN && x.IPv4.Unmap() == y.IPv4.Unmap() && x.IPv6 == y.IPv6 &&
		x.Username == y.Username && x.AKM == y.AKM && x.UserAuth == y.UserAuth &&
		!different(x.Channel, y.Channel) && !different(x.Security, y.Security) && !different(x.Cipher, y.Cipher)
}

func (a clientClaim) bound() bool {
	c := a.client
	return c.SSID != "" && !c.BSSID.IsZero() && c.BSSID.Unicast() && c.RadioID > 0 &&
		!different(a.ap.ID, c.APID) && c.IPv4State != AddressInvalid && c.IPv6State != AddressInvalid
}
