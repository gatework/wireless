package operator

import (
	"context"
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/inspect"
)

func modelOperation(s scope) op.Operation {
	return filteredModel(replay.Model("wireless", "按采集批次和控制器读取终端、AP、射频、认证会话、BSS、冲突、被阻止终端、配置统计及八维覆盖。controller 仅汇总 AP 与射频。筛选条件取交集，再分页。缺失证据见 issues，不能推断整机健康。",
		s.environment, s.bound, []string{"clients", "controller", "aps", "radios", "dot1x_sessions", "mac_sessions", "bss", "ip_conflicts", "blocked_macs", "configuration", "coverage"}, wirelessModel))
}

// Only typed values cross the operator boundary. In particular, a station
// record is not a serializable Client or AuthSession. Both contain usernames,
// raw vendor fields and network labels unrelated to the requested model.
type wirelessRow struct {
	Controller     *controllerCounts  `json:"controller,omitempty"`
	GapCodes       []string           `json:"gaps,omitempty"`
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
	if req.Table == "controller" || req.Table == "aps" || req.Table == "radios" {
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
		row.GapCodes = missing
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
	if controller.ReceiptFailure(req.Member.Receipt) != "" {
		row.Status = evidence.StatusFailed
		return nil, row, []string{"controller_unverified"}, nil
	}
	commands := p.CollectCommands(dim)
	if len(commands) != 1 {
		return nil, row, []string{"unknown_dimension"}, nil
	}
	var source cache.Source
	for _, d := range req.Member.Receipt.Dimensions {
		if d.Dimension != dim {
			continue
		}
		if source != "" || !d.MatchesCommand(commands[0]) {
			row.Status = evidence.StatusFailed
			return nil, row, []string{"invalid_dimension_receipt"}, nil
		}
		row.Status, source = d.Status, d.Source
	}
	if source == "" {
		return nil, row, []string{"dimension_not_requested"}, nil
	}
	c, refs, gaps := req.Select(commands)
	if len(gaps) > 0 || len(refs) != 1 || len(c.Outputs) != 1 {
		if row.Status.Complete() {
			row.Status = evidence.StatusFailed
		}
		if len(gaps) == 0 {
			gaps = []string{"missing_observation"}
		}
		return nil, row, gaps, nil
	}
	if c.Outputs[0].Identity == cache.IdentityMismatch {
		row.Status = evidence.StatusFailed
		return nil, row, []string{"controller_unverified"}, nil
	}
	row.ObservedAt, row.ObservationID, row.Source = c.Outputs[0].RecordedAt, refs[0], source
	if !row.Status.Complete() {
		return nil, row, []string{"incomplete_dimension"}, nil
	}
	snap, err := p.DecodeContext(ctx, c)
	if err != nil {
		return nil, row, nil, err
	}
	status, n, gap := tableEvidence(snap, dim)
	row.Status, row.Facts = status, &n
	if !status.Complete() {
		return nil, row, []string{gap}, nil
	}
	if gap != "" {
		return snap, row, []string{gap}, ctx.Err()
	}
	return snap, row, nil, ctx.Err()
}

// A small count drift preserves usable rows. An ambiguous join key must
// never establish a unique association, even in a different projection.
func tableEvidence(snap *wireless.Snapshot, dim evidence.Dimension) (evidence.Status, int, string) {
	status, n, issues := snap.Observed(dim)
	for _, issue := range issues {
		if issue.Code == string(failure.CodeLimit) {
			return status, n, issue.Code
		}
	}
	switch {
	case snap.AmbiguousIdentity(dim):
		return evidence.StatusPartial, n, "ambiguous_identity"
	case !status.Complete():
		return status, n, "incomplete_decode"
	case len(issues) > 0:
		return status, n, "decode_warning"
	default:
		return status, n, ""
	}
}

// APKey correlates an AP label within the same controller identity across projections.
func APKey(device, name string) string {
	return inspect.APKey(device, name)
}
