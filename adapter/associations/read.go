// Package associations reads wireless endpoint evidence from a single saved collection.
package associations

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/vendors/h3c"
)

// Report is the portable result of a single-collection association lookup.
type Report = wireless.AssociationReport

// Controller carries per-controller coverage and pinned identity.
type Controller = wireless.AssociationController

// Candidate is one association claim.
type Candidate = wireless.AssociationCandidate

// Station links a private client receipt to its authentication sessions.
type Station = wireless.AssociatedStation

type reader struct{ *Report }

// Read returns results for an IP or MAC in the specified wireless collection.
// An unknown collection returns an error wrapping sql.ErrNoRows. Reading never dials devices.
func Read(ctx context.Context, path, collectionID, subject string, selection device.Selector) (Report, error) {
	subject, err := normalize(subject)
	if err != nil {
		return Report{}, err
	}
	r := Report{CollectionID: collectionID, Subject: subject, Controllers: []Controller{}, Candidates: []Candidate{}}
	var private bool
	ref := environment.CollectionRef{Module: "wireless", ID: collectionID}
	err = environment.Read(ctx, path, func(db *sql.DB) error {
		err := db.QueryRowContext(ctx, "SELECT private,metadata.environment FROM metadata JOIN v1_collections ON collection_id=? AND module=?", ref.ID, ref.Module).Scan(&private, &ref.Environment)
		if err != nil {
			return fmt.Errorf("wireless collection: %w", err)
		}
		read := reader{&r}
		if err := read.readControllers(ctx, db, selection, private); err != nil || !private {
			return err
		}
		// Keep the outer generation guard around the private replay. A new
		// publication must not mix an old projection with a different member.
		return read.readStations(ctx, path, ref)
	})
	if err != nil {
		return Report{}, err
	}
	return r, nil
}

func normalize(subject string) (string, error) {
	if ip, err := netip.ParseAddr(subject); err == nil && wireless.AssociationAddress(ip, ip.Unmap().BitLen()).IsValid() {
		return ip.Unmap().String(), nil
	}
	if mac, err := wireless.ParseMAC(subject); err == nil && !mac.IsZero() {
		return mac.String(), nil
	}
	return "", errors.New("wireless association requires an IP or MAC")
}

// Public exports retain the newest inventory metadata for each identity. For a
// historical member with a later collection, only the device-key fields can be
// attributed to this run. A private database has the exact member inventory.
// Compare UTC times without the trailing Z to retain full fractional precision.
// Exact ties still cannot prove which run supplied the public inventory.
const controllerSQL = `SELECT m.device_key,m.failure,coalesce(c.status,'not_requested'),
 d.device_id,d.management_address,d.platform,d.view,d.name,d.vendor,d.model,d.site,d.role,d.labels,
 CASE WHEN ? THEN 0 ELSE EXISTS(SELECT 1 FROM v1_members newer JOIN v1_collections nc USING(collection_id)
  WHERE newer.device_key=m.device_key AND nc.collection_id!=m.collection_id AND
  rtrim(coalesce(nullif(nc.finished_at,''),nc.started_at),'Z')>=rtrim(coalesce(nullif(here.finished_at,''),here.started_at),'Z')) END,
 %s FROM v1_members m JOIN v1_collections here USING(collection_id) JOIN v1_devices d USING(device_key)
 LEFT JOIN v1_coverage c ON c.collection_id=m.collection_id AND c.device_key=m.device_key AND c.dimension='clients'
 WHERE m.collection_id=? ORDER BY d.management_address,m.device_key`

func (r reader) readControllers(ctx context.Context, db *sql.DB, selector device.Selector, private bool) error {
	identity := "''"
	if private {
		identity = "(SELECT device_json FROM private_members p WHERE p.collection_id=m.collection_id AND p.device_key=m.device_key)"
	}
	keys, err := r.controllerKeys(ctx, db, selector, identity, private)
	if err != nil {
		return err
	}
	return r.readCandidates(ctx, db, keys)
}

func (r reader) controllerKeys(ctx context.Context, db *sql.DB, selector device.Selector, identity string, private bool) (keys map[string]bool, err error) {
	rows, err := db.QueryContext(ctx, fmt.Sprintf(controllerSQL, identity), private, r.CollectionID)
	if err != nil {
		return nil, fmt.Errorf("wireless controller coverage: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	keys = make(map[string]bool)
	for rows.Next() {
		c, err := readController(rows)
		if err != nil {
			return nil, err
		}
		if c.InventoryBasis == "identity_only" && !selector.Empty() {
			// A public export cannot establish historical inventory membership.
			continue
		}
		if selector.Match(c.Device) {
			keys[c.DeviceKey] = true
			r.Controllers = append(r.Controllers, c)
		}
	}
	return keys, errors.Join(rows.Err())
}

var privateLabel = regexp.MustCompile(`(?i)(password|passwd|secret|credential|token|private[._-]?key|community|api[._-]?key)`)

func readController(rows *sql.Rows) (Controller, error) {
	var c Controller
	var address, view, labels, pinned string
	var later int
	d := &c.Device
	if err := rows.Scan(&c.DeviceKey, &c.Failure, &c.Status, &d.ID, &address, &d.Platform, &view, &d.Name, &d.Vendor, &d.Model, &d.Site, &d.Role, &labels, &later, &pinned); err != nil {
		return c, fmt.Errorf("wireless controller identity: %w", err)
	}
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return c, fmt.Errorf("wireless controller identity: %w", err)
	}
	d.Mgmt = addr
	switch {
	case pinned != "":
		c.InventoryBasis = "collection"
		var at device.Device
		if err := json.Unmarshal([]byte(pinned), &at); err != nil {
			return c, fmt.Errorf("wireless controller identity: %w", err)
		}
		if cache.DeviceKey(at, at.Labels["view"]) != c.DeviceKey {
			return c, errors.New("wireless controller identity mismatch")
		}
		maps.DeleteFunc(at.Labels, func(key, _ string) bool { return privateLabel.MatchString(key) })
		c.Device = at
	case later > 0:
		c.InventoryBasis = "identity_only"
		c.Device = device.Device{ID: d.ID, Mgmt: addr, Platform: d.Platform}
		if view != "" {
			c.Device.Labels = map[string]string{"view": view}
		}
	default:
		c.InventoryBasis = "public_inventory"
		if err := json.Unmarshal([]byte(labels), &d.Labels); err != nil {
			return c, fmt.Errorf("wireless controller identity: %w", err)
		}
	}
	return c, nil
}

func mappedSubject(subject string) string {
	if ip, err := netip.ParseAddr(subject); err == nil && ip.Is4() {
		return netip.AddrFrom16(ip.As16()).String()
	}
	return subject
}

func (r reader) readCandidates(ctx context.Context, db *sql.DB, selected map[string]bool) (err error) {
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT device_key,coalesce(observation_id,''),location,observed_at
 FROM v1_locations WHERE collection_id=? AND kind='wireless_association' AND subject IN (?,?)
 ORDER BY device_key,location,rtrim(observed_at,'Z'),2`, r.CollectionID, r.Subject, mappedSubject(r.Subject))
	if err != nil {
		return fmt.Errorf("wireless association claims: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var c Candidate
		var observed string
		if err := rows.Scan(&c.DeviceKey, &c.ObservationID, &c.AP, &observed); err != nil {
			return fmt.Errorf("wireless association claim: %w", err)
		}
		if !selected[c.DeviceKey] {
			continue
		}
		c.ObservedAt, err = time.Parse(time.RFC3339Nano, observed)
		if err != nil {
			return fmt.Errorf("wireless association claim: %w", err)
		}
		r.Candidates = append(r.Candidates, c)
	}
	return errors.Join(rows.Err())
}

func (r reader) readStations(ctx context.Context, path string, batch environment.CollectionRef) error {
	vendor := h3c.New(h3c.Options{})
	var previous string
	var snapshot *wireless.Snapshot
	var ref string
	var sessions map[wireless.MAC][]*wireless.AuthSession
	for i := range r.Candidates {
		c := &r.Candidates[i]
		if c.DeviceKey != previous {
			m, err := environment.PinnedMember(ctx, path, batch, c.DeviceKey)
			if err != nil {
				return err
			}
			previous = c.DeviceKey
			snapshot = vendor.Stations(ctx, m.Capture)
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("wireless association replay: %w", err)
			}
			ref = m.SourceObservation(r.CollectionID, snapshot.Clients.Sources)
			sessions = verifiedSessions(r.CollectionID, &m.Member, snapshot)
		}
		if c.ObservationID == "" || ref != c.ObservationID || !snapshot.Clients.ObservedAt.Equal(c.ObservedAt) {
			continue
		}
		for _, s := range snapshot.Clients.Facts {
			if s.APName != c.AP || (s.MAC.String() != r.Subject && s.IPv4.Unmap().String() != r.Subject && s.IPv6.Unmap().String() != r.Subject) {
				continue
			}
			station := stationEvidence(s, sessions[s.MAC], c.ObservedAt)
			c.Stations = append(c.Stations, station)
		}
	}
	return nil
}

func stationEvidence(c wireless.Client, sessions []*wireless.AuthSession, at time.Time) Station {
	st := Station{MAC: c.MAC, IPv4: wireless.AssociationAddress(c.IPv4, 32), IPv6: wireless.AssociationAddress(c.IPv6, 128), SSID: c.SSID, VLAN: c.VLAN}
	if len(sessions) == 0 {
		return st
	}
	view := wireless.ClientView{Client: &c, Access: c.Access(), Sessions: sessions}
	matched, status := view.Authorization()
	switch status {
	case wireless.SessionConflict, wireless.SessionAbsent:
		st.SessionGap = "conflicting_authorization"
	case wireless.SessionUnique:
		a := *matched
		if !wireless.SessionTimeVerified(at, a.ObservedAt) {
			st.SessionGap = "authorization_time_unverified"
			break
		}
		a.IPv4, a.IPv6 = wireless.AssociationAddress(a.IPv4, 32), wireless.AssociationAddress(a.IPv6, 128)
		st.Sessions = []wireless.AuthSession{a}
	case wireless.SessionAmbiguous:
		st.SessionGap = "ambiguous_authorization"
	case wireless.SessionUnverified:
		st.SessionGap = "authorization_time_unverified"
	}
	return st
}

// Never use a client-table timestamp to date an authentication session.
// An incomplete or reused table cannot corroborate a fresh association.
func verifiedSessions(id string, m *environment.Member, s *wireless.Snapshot) map[wireless.MAC][]*wireless.AuthSession {
	out := make(map[wireless.MAC][]*wireless.AuthSession)
	for _, table := range []evidence.Observation[wireless.AuthSession]{s.Dot1X, s.MAC} {
		if !table.Status.Complete() || len(table.Facts) == 0 {
			continue
		}
		ref := observations.Source(m, id, table.Dimension)
		if ref == "" || ref != m.SourceObservation(id, table.Sources) {
			continue
		}
		for _, a := range table.Facts {
			if !a.MAC.IsZero() {
				a.ObservedAt, a.ObservationID, a.Extra = table.ObservedAt, ref, nil
				out[a.MAC] = append(out[a.MAC], &a)
			}
		}
	}
	return out
}
