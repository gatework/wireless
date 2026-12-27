package operator

import (
	"context"
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/inspect"
)

func modelOperation(s scope) op.Operation {
	return replay.Model("wireless", "按采集批次和控制器读取终端、AP、射频、认证会话、BSS、冲突、被阻止终端、配置统计及八维覆盖。仅返回该表的证据，不合并不同批次。",
		s.environment, s.bound, []string{"clients", "aps", "radios", "dot1x_sessions", "mac_sessions", "bss", "ip_conflicts", "blocked_macs", "configuration", "coverage"}, wirelessModel)
}

// Only typed values cross the operator boundary. In particular, a station
// record is not a serializable Client or AuthSession. Both contain usernames,
// raw vendor fields and network labels unrelated to the requested model.
type wirelessRow struct {
	BSSID          string             `json:"bssid,omitempty"`
	Address        netip.Addr         `json:"address,omitzero"`
	NewMAC         string             `json:"new_mac,omitempty"`
	OldMAC         string             `json:"old_mac,omitempty"`
	Templates      *int               `json:"template_count,omitempty"`
	DomainCount    *int               `json:"domain_count,omitempty"`
	APCount        *int               `json:"ap_count,omitempty"`
	Dimension      evidence.Dimension `json:"dimension"`
	Status         evidence.Status    `json:"status"`
	Source         cache.Source       `json:"source,omitempty"`
	ObservationID  string             `json:"observation_id,omitempty"`
	ObservedAt     time.Time          `json:"observed_at,omitzero"`
	Facts          *int               `json:"facts,omitempty"`
	APKey          string             `json:"ap_key,omitempty"`
	APID           int                `json:"ap_id,omitempty"`
	RadioID        int                `json:"radio_id,omitempty"`
	MAC            string             `json:"mac,omitempty"`
	IPv4           netip.Addr         `json:"ipv4,omitzero"`
	IPv6           netip.Addr         `json:"ipv6,omitzero"`
	Channel        int                `json:"channel,omitempty"`
	VLAN           int                `json:"vlan,omitempty"`
	Access         string             `json:"access,omitempty"`
	RSSI           int                `json:"rssi,omitempty"`
	APState        string             `json:"ap_state,omitempty"`
	RadioUp        *bool              `json:"radio_up,omitempty"`
	Band           string             `json:"band,omitempty"`
	UsagePercent   *int               `json:"usage_percent,omitempty"`
	Authenticator  wireless.AuthKind  `json:"authenticator,omitempty"`
	InitialVLAN    int                `json:"initial_vlan,omitempty"`
	AuthorizedVLAN int                `json:"authorized_vlan,omitempty"`
}

func wirelessModel(ctx context.Context, req replay.Request) (replay.Page[wirelessRow], error) {
	var page replay.Page[wirelessRow]
	if err := ctx.Err(); err != nil {
		return page, err
	}
	profile, ok := controller.Lookup(req.Member.Device.Platform)
	if !ok {
		page.Gaps = []string{"unsupported_controller"}
		return page, nil
	}
	if req.Table == "coverage" {
		return wirelessCoverage(ctx, req, profile)
	}
	dim := evidence.Dimension(req.Table)
	if req.Table == "aps" || req.Table == "radios" {
		dim = wireless.DimensionAccessPoints
	}
	snap, base, gaps, err := decodeTable(ctx, req, profile, dim)
	if err != nil {
		return page, err
	}
	page.Gaps = gaps
	if base.ObservationID != "" {
		page.Evidence = []string{base.ObservationID}
	}
	if snap == nil || !base.Status.Complete() {
		return page, nil
	}
	base.Facts = nil
	err = projectRows(ctx, req, snap, base, &page)
	if err != nil {
		return replay.Page[wirelessRow]{}, err
	}
	return page, nil
}

func wirelessCoverage(ctx context.Context, req replay.Request, profile controller.Profile) (replay.Page[wirelessRow], error) {
	var rows []wirelessRow
	var gaps []string
	for _, dim := range wireless.Dimensions() {
		_, row, missing, err := decodeTable(ctx, req, profile, dim)
		if err != nil {
			return replay.Page[wirelessRow]{}, err
		}
		rows = append(rows, row)
		if len(missing) > 0 {
			gaps = append(gaps, "incomplete_"+string(dim))
		}
	}
	page := replay.Paginate(req, rows)
	page.Gaps = gaps
	for _, row := range page.Rows {
		if row.ObservationID != "" {
			page.Evidence = append(page.Evidence, row.ObservationID)
		}
	}
	return page, nil
}

// Decode only one verified table. The authentication and association clocks
// are independent even when the controller returned them in the same sweep.
func decodeTable(ctx context.Context, req replay.Request, p controller.Profile, dim evidence.Dimension) (*wireless.Snapshot, wirelessRow, []string, error) {
	row := wirelessRow{Dimension: dim, Status: evidence.StatusNotRequested}
	commands := p.CollectCommands(dim)
	if len(commands) != 1 {
		return nil, row, []string{"unknown_dimension"}, nil
	}
	var source cache.Source
	for _, d := range req.Member.Receipt.Dimensions {
		if d.Dimension != dim {
			continue
		}
		if req.Member.Receipt.Identity == cache.IdentityMismatch || source != "" || !d.MatchesCommand(commands[0]) || d.Identity == cache.IdentityMismatch || d.Commands[0].Identity == cache.IdentityMismatch {
			row.Status = evidence.StatusFailed
			return nil, row, []string{"invalid_dimension_receipt"}, nil
		}
		row.Status, source = d.Status, d.Source
	}
	if source == "" {
		return nil, row, []string{"dimension_not_requested"}, nil
	}
	c, refs, gaps := req.Select(commands)
	if len(gaps) > 0 || len(refs) != 1 || len(c.Outputs) != 1 || c.Outputs[0].Identity == cache.IdentityMismatch {
		if row.Status.Complete() {
			row.Status = evidence.StatusFailed
		}
		if len(gaps) == 0 {
			gaps = []string{"missing_observation"}
		}
		return nil, row, gaps, nil
	}
	row.ObservedAt, row.ObservationID, row.Source = c.Outputs[0].RecordedAt, refs[0], source
	if !row.Status.Complete() {
		return nil, row, []string{"incomplete_dimension"}, nil
	}
	snap, err := p.DecodeContext(ctx, c)
	if err != nil {
		return nil, row, nil, err
	}
	status, n, issues := snap.Observed(dim)
	row.Status, row.Facts = status, &n
	if snap.AmbiguousIdentity(dim) {
		row.Status = evidence.StatusPartial
		return nil, row, []string{"ambiguous_identity"}, nil
	}
	if !status.Complete() {
		return nil, row, []string{"incomplete_decode"}, nil
	}
	// The decoder tolerates small changes while the controller prints a
	// live table. Preserve those observations without claiming an exact count.
	if len(issues) > 0 {
		return snap, row, []string{"decode_warning"}, ctx.Err()
	}
	return snap, row, nil, ctx.Err()
}

// APKey correlates an AP label within the same controller identity across projections.
func APKey(device, name string) string {
	return inspect.APKey(device, name)
}

// The table is fully validated by decodeTable. Count skipped rows without
// hashing AP labels or allocating address and MAC strings for them.
func skipRow(req replay.Request, page *replay.Page[wirelessRow]) bool {
	if page.Total < req.Offset || len(page.Rows) >= req.Limit {
		page.Total++
		return true
	}
	return false
}

func window[T any](req replay.Request, page *replay.Page[wirelessRow], rows []T) []T {
	selected := replay.Paginate(req, rows)
	page.Total = selected.Total
	page.Rows = make([]wirelessRow, 0, len(selected.Rows))
	return selected.Rows
}

func projectRows(ctx context.Context, req replay.Request, s *wireless.Snapshot, base wirelessRow, page *replay.Page[wirelessRow]) error {
	switch req.Table {
	case "bss":
		for _, b := range window(req, page, s.BSS.Facts) {
			if err := ctx.Err(); err != nil {
				return err
			}
			row := base
			row.APKey, row.RadioID, row.BSSID, row.VLAN = APKey(req.DeviceKey, b.APName), b.RadioID, b.BSSID.String(), b.VLAN
			page.Rows = append(page.Rows, row)
		}
	case "ip_conflicts":
		for _, c := range window(req, page, s.Conflicts.Facts) {
			if err := ctx.Err(); err != nil {
				return err
			}
			row := base
			row.Address, row.OldMAC, row.NewMAC = c.IP.WithZone(""), c.OldMAC.String(), c.NewMAC.String()
			page.Rows = append(page.Rows, row)
		}
	case "blocked_macs":
		for _, b := range window(req, page, s.Blocked.Facts) {
			if err := ctx.Err(); err != nil {
				return err
			}
			row := base
			row.MAC = b.MAC.String()
			page.Rows = append(page.Rows, row)
		}
	case "configuration":
		for _, cfg := range window(req, page, s.Configuration.Facts) {
			row := base
			row.Templates, row.DomainCount, row.APCount = new(len(cfg.Templates)), new(len(cfg.Domains)), new(len(cfg.APs))
			page.Rows = append(page.Rows, row)
		}
	case "clients":
		for _, c := range window(req, page, s.Clients.Facts) {
			if err := ctx.Err(); err != nil {
				return err
			}
			row := base
			row.APKey, row.APID, row.RadioID = APKey(req.DeviceKey, c.APName), c.APID, c.RadioID
			row.MAC, row.IPv4, row.IPv6 = c.MAC.String(), wireless.AssociationAddress(c.IPv4, 32), wireless.AssociationAddress(c.IPv6, 128)
			row.Channel, row.VLAN, row.Access, row.RSSI = c.Channel, c.VLAN, c.Access().String(), c.RSSI
			page.Rows = append(page.Rows, row)
		}
	case "aps", "radios":
		return projectAPs(ctx, req, s, base, page)
	case "dot1x_sessions", "mac_sessions":
		return projectSessions(ctx, req, s, base, page)
	}
	return ctx.Err()
}

func projectSessions(ctx context.Context, req replay.Request, s *wireless.Snapshot, base wirelessRow, page *replay.Page[wirelessRow]) error {
	sessions := s.Dot1X.Facts
	if req.Table == "mac_sessions" {
		sessions = s.MAC.Facts
	}
	for _, a := range window(req, page, sessions) {
		if err := ctx.Err(); err != nil {
			return err
		}
		row := base
		row.APKey, row.RadioID = APKey(req.DeviceKey, a.APName), a.RadioID
		row.MAC, row.IPv4, row.IPv6 = a.MAC.String(), wireless.AssociationAddress(a.IPv4, 32), wireless.AssociationAddress(a.IPv6, 128)
		row.Authenticator, row.InitialVLAN, row.AuthorizedVLAN = a.Kind, a.InitialVLAN, a.AuthorizedVLAN
		page.Rows = append(page.Rows, row)
	}
	return ctx.Err()
}

// Controller extensions are free text. Only established AP states are public.
func publicAPState(state wireless.APState) string {
	if state == wireless.APRun || state == wireless.APIdle {
		return string(state)
	}
	return "unknown"
}

func projectAPs(ctx context.Context, req replay.Request, s *wireless.Snapshot, base wirelessRow, page *replay.Page[wirelessRow]) error {
	for _, ap := range s.AccessPoints.Facts {
		if err := ctx.Err(); err != nil {
			return err
		}
		if req.Table == "aps" && skipRow(req, page) {
			continue
		}
		if req.Table == "radios" && (page.Total+len(ap.Radios) <= req.Offset || len(page.Rows) >= req.Limit) {
			page.Total += len(ap.Radios)
			continue
		}
		row := base
		row.APKey, row.APID = APKey(req.DeviceKey, ap.Name), ap.ID
		if !ap.MAC.IsZero() {
			row.MAC = ap.MAC.String()
		}
		if req.Table == "aps" {
			row.IPv4, row.IPv6 = wireless.AssociationAddress(ap.IP, 32), wireless.AssociationAddress(ap.IP, 128)
			row.APState = publicAPState(ap.State)
			page.Add(req, row)
			continue
		}
		for _, radio := range ap.Radios {
			if skipRow(req, page) {
				continue
			}
			r := row
			r.RadioID, r.Band, r.Channel = radio.ID, radio.Band().String(), radio.Channel
			if !radio.StateUnknown {
				r.RadioUp = &radio.Up
			}
			if radio.Measured() {
				r.UsagePercent = &radio.Usage
			}
			page.Add(req, r)
		}
	}
	return ctx.Err()
}
