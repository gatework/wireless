package operator

import (
	"context"
	"slices"

	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/wireless"
)

// Count all matches, but format addresses and publish keys only for this
// window. The single-entry cache also bounds memory for arbitrary AP names.
type modelWindow struct {
	req               replay.Request
	page              *replay.Page[wirelessRow]
	base              wirelessRow
	filter            modelFilter
	lastName, lastKey string
}

func (w *modelWindow) take() bool {
	index := w.page.Total
	w.page.Total++
	return index >= w.req.Offset && len(w.page.Rows) < w.req.Limit
}

func (w *modelWindow) append(row wirelessRow) { w.page.Rows = append(w.page.Rows, row) }

func (w *modelWindow) key(name string) string {
	if w.lastName != name {
		w.lastName, w.lastKey = name, APKey(w.req.DeviceKey, name)
	}
	return w.lastKey
}

func (w *modelWindow) matchAP(name string) bool {
	return w.filter.APKey == "" || w.key(name) == w.filter.APKey
}

func (w *modelWindow) gap(code string) {
	if !slices.Contains(w.page.Gaps, code) {
		w.page.Gaps = append(w.page.Gaps, code)
	}
}

func projectRows(ctx context.Context, req replay.Request, s *wireless.Snapshot, base wirelessRow, page *replay.Page[wirelessRow]) error {
	f, _ := ctx.Value(modelFilterKey{}).(modelFilter)
	w := modelWindow{req: req, base: base, page: page, filter: f}
	switch req.Table {
	case "configuration":
		for _, cfg := range s.Configuration.Facts {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !w.take() {
				continue
			}
			row := base
			row.Templates, row.DomainCount, row.APCount = new(len(cfg.Templates)), new(len(cfg.Domains)), new(len(cfg.APs))
			w.append(row)
		}
		return ctx.Err()
	case "controller":
		return w.controller(ctx, s)
	case "clients":
		return projectFlat(ctx, &w, s.Clients.Facts, w.matchClient, w.clientRow)
	case "aps", "radios":
		return w.accessPoints(ctx, s.AccessPoints.Facts)
	case "dot1x_sessions":
		return projectFlat(ctx, &w, s.Dot1X.Facts, w.matchSession, w.sessionRow)
	case "mac_sessions":
		return projectFlat(ctx, &w, s.MAC.Facts, w.matchSession, w.sessionRow)
	case "bss":
		return projectFlat(ctx, &w, s.BSS.Facts, w.matchBSS, w.bssRow)
	case "ip_conflicts":
		return projectFlat(ctx, &w, s.Conflicts.Facts, w.filter.conflict, w.conflictRow)
	case "blocked_macs":
		return projectFlat(ctx, &w, s.Blocked.Facts, w.matchBlocked, w.blockedRow)
	}
	return ctx.Err()
}

// Flat tables have one result per input row. Without predicates the slice
// gives the exact total. With predicates every input must be checked, even
// beyond the page, but only requested rows need formatting.
func projectFlat[T any](ctx context.Context, w *modelWindow, rows []T, match func(*T) bool, project func(*T) wirelessRow) error {
	filtered := w.filter != (modelFilter{})
	if !filtered {
		window := replay.Paginate(w.req, rows)
		w.page.Total = window.Total
		rows = window.Rows
		w.page.Rows = make([]wirelessRow, 0, len(rows))
	}
	for i := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		if filtered && (!match(&rows[i]) || !w.take()) {
			continue
		}
		w.append(project(&rows[i]))
	}
	return ctx.Err()
}

func (w *modelWindow) matchBSS(b *wireless.BSS) bool {
	return w.filter.mac(b.BSSID) && w.station(b.APName, b.RadioID, stationIP{})
}
func (w *modelWindow) bssRow(b *wireless.BSS) wirelessRow {
	row := w.base
	row.APKey, row.RadioID, row.BSSID, row.VLAN = w.key(b.APName), b.RadioID, b.BSSID.String(), b.VLAN
	return row
}

func (w *modelWindow) conflictRow(c *wireless.IPConflict) wirelessRow {
	row := w.base
	row.Address, row.OldMAC, row.NewMAC = c.IP.WithZone(""), c.OldMAC.String(), c.NewMAC.String()
	return row
}

func (w *modelWindow) matchBlocked(b *wireless.BlockedMAC) bool { return w.filter.mac(b.MAC) }
func (w *modelWindow) blockedRow(b *wireless.BlockedMAC) wirelessRow {
	row := w.base
	row.MAC = b.MAC.String()
	return row
}

func (w *modelWindow) clientRow(c *wireless.Client) wirelessRow {
	row := w.base
	row.APKey, row.APID, row.RadioID = w.key(c.APName), c.APID, c.RadioID
	row.MAC, row.IPv4, row.IPv6 = c.MAC.String(), wireless.AssociationAddress(c.IPv4, 32), wireless.AssociationAddress(c.IPv6, 128)
	row.Channel, row.VLAN, row.Access, row.RSSI = c.Channel, c.VLAN, c.Access().String(), c.RSSI
	return row
}

func (w *modelWindow) matchClient(c *wireless.Client) bool {
	f := w.filter
	if !f.mac(c.MAC) || f.RSSIBelow != 0 && c.RSSI >= f.RSSIBelow {
		return false
	}
	if !w.station(c.APName, c.RadioID, stationIP{c.IPv4, c.IPv6, c.IPv4State, c.IPv6State}) {
		return false
	}
	if f.RSSIBelow != 0 && c.RSSI <= 0 {
		w.gap("rssi_unknown")
		return false
	}
	return true
}

func (w *modelWindow) matchSession(a *wireless.AuthSession) bool {
	return w.filter.mac(a.MAC) && w.station(a.APName, a.RadioID, stationIP{a.IPv4, a.IPv6, a.IPv4State, a.IPv6State})
}

func (w *modelWindow) sessionRow(a *wireless.AuthSession) wirelessRow {
	row := w.base
	row.APKey, row.RadioID = w.key(a.APName), a.RadioID
	row.MAC, row.IPv4, row.IPv6 = a.MAC.String(), wireless.AssociationAddress(a.IPv4, 32), wireless.AssociationAddress(a.IPv6, 128)
	row.Authenticator, row.InitialVLAN, row.AuthorizedVLAN = a.Kind, a.InitialVLAN, a.AuthorizedVLAN
	return row
}

func publicAPState(state wireless.APState) string {
	if state == wireless.APRun || state == wireless.APIdle {
		return string(state)
	}
	return "unknown"
}

func (w *modelWindow) accessPoints(ctx context.Context, aps []wireless.AccessPoint) error {
	f := w.filter
	for i := range aps {
		if err := ctx.Err(); err != nil {
			return err
		}
		ap := &aps[i]
		if !w.matchInventory(ap) {
			continue
		}
		if w.req.Table == "aps" {
			state := publicAPState(ap.State)
			if state == "unknown" {
				w.gap("ap_state_unknown")
			}
			if f.APState != "" && f.APState != state || !w.take() {
				continue
			}
			row := w.apRow(ap)
			row.IPv4, row.IPv6 = wireless.AssociationAddress(ap.IP, 32), wireless.AssociationAddress(ap.IP, 128)
			row.APState = state
			w.append(row)
			continue
		}
		if ap.Running() && len(ap.Radios) == 0 {
			w.gap("radio_inventory_unknown")
		}
		for j := range ap.Radios {
			if err := ctx.Err(); err != nil {
				return err
			}
			w.radio(ap, &ap.Radios[j])
		}
	}
	return ctx.Err()
}

func (w *modelWindow) apRow(ap *wireless.AccessPoint) wirelessRow {
	row := w.base
	row.APKey, row.APID = w.key(ap.Name), ap.ID
	if !ap.MAC.IsZero() {
		row.MAC = ap.MAC.String()
	}
	return row
}

func (w *modelWindow) radio(ap *wireless.AccessPoint, r *wireless.Radio) {
	if !w.filter.radio(r.ID) {
		return
	}
	known := ap.Running() && r.OperationalKnown()
	measured := known && r.Measured()
	if !known {
		w.gap("radio_state_unknown")
	} else if r.Up && !measured {
		w.gap("usage_unknown")
	}
	if minUsage := w.filter.MinUsage; minUsage != nil && (!measured || r.Usage < *minUsage) {
		return
	}
	if !w.take() {
		return
	}
	row := w.apRow(ap)
	row.RadioID, row.Band, row.Channel = r.ID, r.Band().String(), r.Channel
	if known {
		row.RadioUp = new(r.Up)
	}
	if measured {
		row.UsagePercent = new(r.Usage)
	}
	w.append(row)
}
