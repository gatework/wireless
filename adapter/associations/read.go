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

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

// Report includes all selected controllers, even those that failed to observe clients.
type Report struct {
	CollectionID string       `json:"collection_id"`
	Subject      string       `json:"subject"`
	Controllers  []Controller `json:"controllers"`
	Candidates   []Candidate  `json:"candidates"`
}

// Controller describes the selected inventory identity and its client coverage.
type Controller struct {
	Device         device.Device   `json:"device"`
	DeviceKey      string          `json:"device_key"`
	Status         evidence.Status `json:"status"`
	Failure        string          `json:"failure,omitempty"`
	InventoryBasis string          `json:"inventory_basis"`
}

// Candidate is one recorded association. Public exports carry the AP claim.
// Stations carry the additional evidence available from a private capture.
type Candidate struct {
	DeviceKey     string    `json:"device_key"`
	ObservationID string    `json:"observation_id,omitempty"`
	AP            string    `json:"ap"`
	ObservedAt    time.Time `json:"observed_at"`
	Stations      []Station `json:"stations,omitempty"`
}

// Station links client and authentication evidence by exact MAC on the same AC.
// The collection supplies no routing-instance identity.
type Station struct {
	MAC      wireless.MAC           `json:"mac"`
	IPv4     netip.Addr             `json:"ipv4,omitzero"`
	IPv6     netip.Addr             `json:"ipv6,omitzero"`
	SSID     string                 `json:"ssid,omitempty"`
	VLAN     int                    `json:"vlan,omitempty"`
	Sessions []wireless.AuthSession `json:"sessions,omitempty"`
}

// Read returns results for an IP or MAC in the specified wireless collection.
// An unknown collection returns an error wrapping sql.ErrNoRows. Reading never dials devices.
func Read(ctx context.Context, path, collectionID, subject string, selection device.Selector) (Report, error) {
	subject, err := normalize(subject)
	if err != nil {
		return Report{}, err
	}
	r := Report{CollectionID: collectionID, Subject: subject, Controllers: []Controller{}, Candidates: []Candidate{}}
	var private bool
	err = environment.Read(ctx, path, func(db *sql.DB) error {
		err := db.QueryRowContext(ctx, "SELECT private FROM metadata JOIN v1_collections ON collection_id=? AND module='wireless'", collectionID).Scan(&private)
		if err != nil {
			return fmt.Errorf("wireless collection: %w", err)
		}
		return r.readControllers(ctx, db, selection, private)
	})
	if err == nil && private {
		err = r.readStations(ctx, path)
	}
	if err != nil {
		return Report{}, err
	}
	return r, nil
}

func normalize(subject string) (string, error) {
	if ip, err := netip.ParseAddr(subject); err == nil {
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

func (r *Report) readControllers(ctx context.Context, db *sql.DB, selector device.Selector, private bool) error {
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

func (r *Report) controllerKeys(ctx context.Context, db *sql.DB, selector device.Selector, identity string, private bool) (keys map[string]bool, err error) {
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

func (r *Report) readCandidates(ctx context.Context, db *sql.DB, selected map[string]bool) (err error) {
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

func (r *Report) readStations(ctx context.Context, path string) error {
	vendor := h3c.New(h3c.Options{})
	var previous string
	var snapshot *wireless.Snapshot
	var ref string
	for i := range r.Candidates {
		c := &r.Candidates[i]
		if c.DeviceKey != previous {
			m, err := environment.LoadMember(ctx, path, r.CollectionID, c.DeviceKey)
			if err != nil {
				return err
			}
			previous = c.DeviceKey
			snapshot = vendor.Stations(ctx, m.Capture)
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("wireless association replay: %w", err)
			}
			ref = m.SourceObservation(r.CollectionID, snapshot.Clients.Sources)
		}
		if c.ObservationID == "" || ref != c.ObservationID || !snapshot.Clients.ObservedAt.Equal(c.ObservedAt) {
			continue
		}
		for _, s := range snapshot.Clients.Facts {
			if s.APName != c.AP || (s.MAC.String() != r.Subject && s.IPv4.Unmap().String() != r.Subject && s.IPv6.Unmap().String() != r.Subject) {
				continue
			}
			station := Station{MAC: s.MAC, IPv4: s.IPv4, IPv6: s.IPv6, SSID: s.SSID, VLAN: s.VLAN}
			for _, a := range snapshot.Sessions() {
				if !s.MAC.IsZero() && a.MAC == s.MAC {
					a.Extra = nil
					station.Sessions = append(station.Sessions, a)
				}
			}
			c.Stations = append(c.Stations, station)
		}
	}
	return nil
}
