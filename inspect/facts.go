package inspect

import (
	"context"
	"net/netip"
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

const (
	aps     = wireless.DimensionAccessPoints
	clients = wireless.DimensionClients
)

// APKey correlates a label within one controller. Hardware replacement is
// assessed independently when comparing historical outcomes.
func APKey(device, name string) string {
	if name == "" {
		return ""
	}
	return string(evidence.NewHasher("wireless/ap/v1").String("controller", device).String("name", name).Sum())
}

func positive(n int) *int {
	if n > 0 {
		return &n
	}
	return nil
}

// Controller returns coverage, capacity and counts from this batch alone.
func (r *Reader) Controller(ctx context.Context, q Query) (Page[Controller], error) {
	if err := ValidateQuery("controller.get", q); err != nil {
		return Page[Controller]{}, err
	}
	return facts(ctx, r, q, wireless.Dimensions(), func(ctx context.Context, p *Page[Controller], s *sweep) error {
		if !p.take() {
			return ctx.Err()
		}
		snap := s.snapshot
		addr, _ := netip.ParseAddr(snap.Controller.Host)
		row := Controller{DeviceKey: s.key, Address: addr.WithZone("")}
		if s.verified(aps) {
			row.APs = new(len(snap.AccessPoints.Facts))
			row.Capacity = positive(snap.Capacity.Max)
			if !snap.Capacity.LicensesRemainingUnknown && snap.Capacity.Licenses > 0 {
				row.Remaining = &snap.Capacity.LicensesRemaining
			}
		}
		if s.verified(clients) && !slices.Contains(s.gaps, "decode_warning_clients") {
			row.Clients = new(len(snap.Clients.Facts))
		}
		p.Rows = append(p.Rows, row)
		return ctx.Err()
	})
}

// AccessPoints reconciles confirmed replicas across the authorized batch.
// A controller or AP filter always shows the original inventory.
func (r *Reader) AccessPoints(ctx context.Context, q Query) (Page[AccessPoint], error) {
	return r.accessPoints(ctx, q, nil)
}

// MatchAccessPoints resolves an inventory selection within a fixed batch.
// The predicate sees only the AP projection, after replica reconciliation
// and before pagination. No client evidence is loaded or inferred.
func (r *Reader) MatchAccessPoints(ctx context.Context, q Query, match func(AccessPoint) bool) (Page[AccessPoint], error) {
	if match == nil || q.APKey != "" {
		return Page[AccessPoint]{}, ErrQuery
	}
	return r.accessPoints(ctx, q, match)
}

func (r *Reader) accessPoints(ctx context.Context, q Query, match func(AccessPoint) bool) (Page[AccessPoint], error) {
	name := "ap.list"
	if q.APKey != "" {
		name = "ap.get"
	}
	if err := ValidateQuery(name, q); err != nil {
		return Page[AccessPoint]{}, err
	}
	return guarded(ctx, r, func(ctx context.Context) (Page[AccessPoint], error) {
		var list apList
		dims := []evidence.Dimension{aps}
		if match == nil && !q.InventoryOnly {
			dims = append(dims, clients)
		}
		p, err := facts(ctx, r, q, dims, list.add)
		if err != nil {
			return Page[AccessPoint]{}, err
		}
		filter := match
		if q.APID != 0 || q.APIP != "" {
			ip, _ := netip.ParseAddr(q.APIP)
			filter = func(row AccessPoint) bool {
				return (q.APID == 0 || q.APID == row.APID) && (q.APIP == "" || ip.Unmap() == row.Address.Unmap()) && (match == nil || match(row))
			}
		}
		err = list.page(ctx, &p, filter)
		if filter != nil {
			p.Unique = new(p.Total == 1 && !slices.ContainsFunc(p.EvidenceIssues, func(issue EvidenceIssue) bool { return issue.Dimension != clients }))
		}
		return p, err
	})
}

// Exclude stale client rows before checking AP identities. An old name
// or identifier must not turn a newer inventory into an apparent conflict.
func (s *sweep) apCounts(ctx context.Context, p *Page[AccessPoint], idx *wireless.ServingRadios) (map[string]int, bool, error) {
	if !s.verified(clients) || slices.Contains(s.gaps, "decode_warning_clients") {
		return nil, false, nil
	}
	if !wireless.SessionTimeVerified(s.refs[aps].ObservedAt, s.refs[clients].ObservedAt) {
		p.gap("observation_time_mismatch")
		return nil, false, nil
	}
	counts := make(map[string]int, len(s.snapshot.AccessPoints.Facts))
	for i := range s.snapshot.Clients.Facts {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		c := &s.snapshot.Clients.Facts[i]
		idx.Add(c)
		counts[c.APName]++
	}
	return counts, true, nil
}

func (q Query) match(key string, id int) bool {
	return (q.APKey == "" || q.APKey == key) && (q.RadioID == 0 || q.RadioID == id)
}

// Radios returns radio measurements with explicit units.
func (r *Reader) Radios(ctx context.Context, q Query) (Page[Radio], error) {
	if err := ValidateQuery("radio.list", q); err != nil {
		return Page[Radio]{}, err
	}
	return facts(ctx, r, q, []evidence.Dimension{aps}, func(ctx context.Context, p *Page[Radio], s *sweep) error {
		if !s.verified(aps) {
			return ctx.Err()
		}
		for _, ap := range s.snapshot.AccessPoints.Facts {
			if err := ctx.Err(); err != nil {
				return err
			}
			key := APKey(s.key, ap.Name)
			for _, v := range ap.Radios {
				if !q.match(key, v.ID) || !p.take() {
					continue
				}
				p.Rows = append(p.Rows, radioRow(s, key, ap.Running(), v))
			}
		}
		return ctx.Err()
	})
}

// Networks lists BSS rows without exporting service template names or SSIDs.
func (r *Reader) Networks(ctx context.Context, q Query) (Page[BSS], error) {
	if err := ValidateQuery("bss.list", q); err != nil {
		return Page[BSS]{}, err
	}
	const dim = wireless.DimensionBSS
	return facts(ctx, r, q, []evidence.Dimension{dim}, func(ctx context.Context, p *Page[BSS], s *sweep) error {
		if !s.verified(dim) {
			return ctx.Err()
		}
		for _, b := range s.snapshot.BSS.Facts {
			if err := ctx.Err(); err != nil {
				return err
			}
			key := APKey(s.key, b.APName)
			if !q.match(key, b.RadioID) || !p.take() {
				continue
			}
			obj := ObjectRef{Kind: "bss", DeviceKey: s.key, APKey: key, RadioID: b.RadioID}
			p.Rows = append(p.Rows, BSS{Object: obj, BSSID: b.BSSID.String(), VLAN: positive(b.VLAN), EvidenceRefs: s.ids(dim)})
		}
		return ctx.Err()
	})
}

// ExactTarget rejects names, prefixes, zones and MAC fragments.
func ExactTarget(target string, macOnly bool) (wireless.Query, error) {
	q, err := wireless.ParseQuery(target)
	if err == nil {
		if mac, ok := q.MAC(); ok && !mac.IsZero() && mac.Unicast() {
			return q, nil
		}
		if ip, ok := q.Addr(); ok && !macOnly && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() {
			return q, nil
		}
	}
	return wireless.Query{}, ErrQuery
}

func client(s *sweep, c *wireless.Client, key string) Client {
	out := Client{Object: ObjectRef{Kind: "client", DeviceKey: s.key, MAC: c.MAC.String(), APKey: key, RadioID: c.RadioID},
		IPv4: wireless.AssociationAddress(c.IPv4, 32), IPv6: wireless.AssociationAddress(c.IPv6, 128), VLAN: positive(c.VLAN),
		Access: c.Access().String(), Signal: positive(c.RSSI), EvidenceRefs: []string{s.refs[clients].ID}}
	if !c.BSSID.IsZero() {
		out.BSSID = c.BSSID.String()
	}
	return out
}

// Clients returns exact IP/MAC matches or a page of associated stations.
// Controller-scoped reads preserve physical observations. Across controllers,
// apply the configured weak-signal threshold only after reconciling replicas.
func (r *Reader) Clients(ctx context.Context, q Query) (Page[Client], error) {
	if err := ValidateQuery("client.list", q); err != nil {
		return Page[Client]{}, err
	}
	target, err := ExactTarget(q.Target, false)
	if q.Target != "" && err != nil {
		return Page[Client]{}, err
	}
	return guarded(ctx, r, func(ctx context.Context) (Page[Client], error) {
		candidates := associationCandidates{target: target}
		var matches map[wireless.MAC]bool
		if mac, ok := target.MAC(); ok {
			matches = map[wireless.MAC]bool{mac: true}
		}
		p, err := facts(ctx, r, q, []evidence.Dimension{clients}, func(ctx context.Context, p *Page[Client], s *sweep) error {
			if !s.observedClients() {
				return ctx.Err()
			}
			if p.Scope.Devices < 2 || q.DeviceKey != "" || q.APKey != "" {
				return s.appendClients(ctx, p, q, target, nil)
			}
			// Each controller has at most one row per MAC on an unambiguous
			// table. Only a third controller can add an unseen competitor.
			if _, ip := target.Addr(); ip && p.Scope.Devices > 2 && candidates.competing == nil {
				candidates.competing = make(map[wireless.MAC]bool)
			}
			return candidates.add(ctx, s, matches)
		})
		if err != nil {
			return Page[Client]{}, err
		}
		err = r.pageClients(ctx, &p, &candidates, q)
		return p, err
	})
}

func (s *sweep) appendClients(ctx context.Context, p *Page[Client], q Query, target wireless.Query, backups map[wireless.MAC]*sweep) error {
	keys := map[string]string{}
	paired := false
	for i := range s.snapshot.Clients.Facts {
		if err := ctx.Err(); err != nil {
			return err
		}
		c := &s.snapshot.Clients.Facts[i]
		if q.Target != "" && !target.MatchClient(*c) {
			continue
		}
		// Reconcile before the signal filter: a weak backup cannot stand
		// in for a strong master, even if the backup sorted first.
		backup := backups[c.MAC]
		paired = paired || backup != nil
		if backup == s {
			continue
		}
		if keys[c.APName] == "" {
			keys[c.APName] = APKey(s.key, c.APName)
		}
		key := keys[c.APName]
		if !q.match(key, c.RadioID) {
			continue
		}
		if q.Weak && c.RSSI <= 0 {
			p.gap("signal_unavailable")
			continue
		}
		if q.Weak && c.RSSI >= p.Scope.WeakBelowDB {
			continue
		}
		if p.take() {
			row := client(s, c, key)
			if backup != nil {
				row.EvidenceRefs = append(row.EvidenceRefs, backup.refs[clients].ID, s.refs[aps].ID, backup.refs[aps].ID)
			}
			p.Rows = append(p.Rows, row)
		}
	}
	if paired {
		p.Observations = append(p.Observations, s.refs[aps])
	}
	return ctx.Err()
}

// Sessions returns 802.1X and MAC records independently of association claims.
func (r *Reader) Sessions(ctx context.Context, q Query) (Page[AuthSession], error) {
	if err := ValidateQuery("auth.sessions", q); err != nil {
		return Page[AuthSession]{}, err
	}
	target, err := ExactTarget(q.Target, true)
	if q.Target != "" && err != nil {
		return Page[AuthSession]{}, err
	}
	dims := []evidence.Dimension{wireless.DimensionDot1X, wireless.DimensionMAC, clients}
	return facts(ctx, r, q, dims, func(ctx context.Context, p *Page[AuthSession], s *sweep) error {
		return s.appendSessions(ctx, p, target)
	})
}

func (s *sweep) sessionClients(ctx context.Context, target wireless.Query) (map[wireless.MAC]*wireless.Client, error) {
	mac, single := target.MAC()
	byMAC := make(map[wireless.MAC]*wireless.Client)
	for i := range s.snapshot.Clients.Facts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c := &s.snapshot.Clients.Facts[i]
		if single && mac != c.MAC {
			continue
		}
		if _, duplicate := byMAC[c.MAC]; duplicate {
			byMAC[c.MAC] = nil
		} else {
			byMAC[c.MAC] = c
		}
	}
	return byMAC, ctx.Err()
}

func (s *sweep) appendSessions(ctx context.Context, p *Page[AuthSession], target wireless.Query) error {
	byMAC, err := s.sessionClients(ctx, target)
	if err != nil {
		return err
	}
	for _, table := range []evidence.Observation[wireless.AuthSession]{s.snapshot.Dot1X, s.snapshot.MAC} {
		if !s.verified(table.Dimension) {
			continue
		}
		for i := range table.Facts {
			a := &table.Facts[i]
			if err := ctx.Err(); err != nil {
				return err
			}
			if p.Scope.Target != "" && !target.MatchMAC(a.MAC) {
				continue
			}
			c, found := byMAC[a.MAC]
			// Establish the same verdict on every page, but only build keys
			// and evidence references for the requested rows.
			var row AuthSession
			s.associateSession(table.Dimension, a, c, found, &row)
			if row.AssociationReason != "" && row.SessionStatus != string(wireless.SessionAbsent) {
				p.gap(row.AssociationReason)
			}
			if p.take() {
				row.Object = ObjectRef{Kind: "auth_session", DeviceKey: s.key, APKey: APKey(s.key, a.APName), RadioID: a.RadioID, MAC: a.MAC.String()}
				row.Authenticator, row.InitialVLAN, row.AuthorizedVLAN = string(a.Kind), positive(a.InitialVLAN), positive(a.AuthorizedVLAN)
				if !a.OnlineSince.IsZero() {
					row.OnlineSince = new(a.OnlineSince)
				}
				row.ObservedAt = s.refs[table.Dimension].ObservedAt
				row.EvidenceRefs = s.ids(table.Dimension, clients)
				p.Rows = append(p.Rows, row)
			}
		}
	}
	return ctx.Err()
}

// An old session can still be inspected. It cannot corroborate a different
// collection time, even if the device clock or reported duration looks right.
func (s *sweep) associateSession(dim evidence.Dimension, a *wireless.AuthSession, c *wireless.Client, found bool, row *AuthSession) {
	ref, stations := s.refs[dim], s.refs[clients]
	row.SessionStatus = string(wireless.SessionUnverified)
	if !s.verified(clients) {
		row.AssociationReason = "client_evidence_unavailable"
		if found && c == nil {
			row.SessionStatus, row.AssociationReason = string(wireless.SessionAmbiguous), "ambiguous_association"
		}
		return
	}
	if stations.Source != cache.SourceCollected || ref.Source != cache.SourceCollected || stations.ObservedAt.IsZero() || ref.ObservedAt.IsZero() {
		row.AssociationReason = "unverified_source"
		return
	}
	aligned := wireless.SessionTimeVerified(stations.ObservedAt, ref.ObservedAt)
	row.AssociationTimeVerified = &aligned
	switch {
	case !aligned:
		row.AssociationReason = "observation_time_mismatch"
	case !found:
		row.SessionStatus, row.AssociationReason = string(wireless.SessionAbsent), "association_unobserved"
	case c == nil:
		row.SessionStatus, row.AssociationReason = string(wireless.SessionAmbiguous), "ambiguous_association"
	case c.Access() == wireless.AccessUnknown:
		row.AssociationReason = "authenticator_unknown"
	default:
		v := wireless.ClientView{Client: c, Access: c.Access(), Sessions: []*wireless.AuthSession{a}}
		_, status := v.Authorization()
		row.SessionStatus = string(status)
		if status == wireless.SessionConflict {
			row.AssociationReason = "association_conflict"
		}
	}
}

func radioRow(s *sweep, key string, running bool, v wireless.Radio) Radio {
	row := Radio{Object: ObjectRef{Kind: "radio", DeviceKey: s.key, APKey: key, RadioID: v.ID},
		Band: v.Band().String(), Channel: positive(v.Channel), EvidenceRefs: s.ids(aps)}
	if !running {
		return row
	}
	if v.OperationalKnown() {
		row.Up = &v.Up
	}
	if v.Measured() {
		row.Usage = &v.Usage
	}
	if n, ok := v.Noise(); ok {
		row.Noise = &n
	}
	if mhz, ok := v.FixedBandwidth(); ok {
		row.Bandwidth = new(mhz)
	}
	return row
}
