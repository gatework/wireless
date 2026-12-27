package operator

import (
	"context"
	"encoding/json"
	"maps"
	"net/netip"
	"slices"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/wireless"
)

type modelFilter struct {
	MAC       wireless.MAC `json:"mac"`
	IP        netip.Addr   `json:"ip"`
	APKey     string       `json:"ap_key"`
	RadioID   int          `json:"radio_id"`
	APState   string       `json:"ap_state"`
	MinUsage  *int         `json:"min_usage_percent"`
	RSSIBelow int          `json:"rssi_below"`
}

type selectorField struct {
	tables []string
	schema map[string]any
}

func modelSelectors() map[string]selectorField {
	type field = map[string]any
	return map[string]selectorField{
		"mac":               {[]string{"clients", "aps", "radios", "dot1x_sessions", "mac_sessions", "bss", "ip_conflicts", "blocked_macs"}, field{"type": "string", "minLength": 12, "maxLength": 32, "description": "完整单播 MAC。aps 和 radios 用 AP MAC，bss 用 BSSID，ip_conflicts 匹配任一端，其余为终端。"}},
		"ip":                {[]string{"clients", "aps", "dot1x_sessions", "mac_sessions", "ip_conflicts"}, field{"type": "string", "minLength": 2, "maxLength": 45, "description": "clients、aps、认证会话或 ip_conflicts 的单个 IPv4/IPv6 地址，禁止区域标识。"}},
		"ap_key":            {[]string{"clients", "aps", "radios", "dot1x_sessions", "mac_sessions", "bss"}, field{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "同一控制器返回的 ap_key，适用于终端、AP、射频、会话和 BSS。"}},
		"radio_id":          {[]string{"clients", "radios", "dot1x_sessions", "mac_sessions", "bss"}, field{"type": "integer", "minimum": 1, "maximum": 65535, "description": "终端、射频、会话或 BSS 的射频编号，结合 ap_key 限定单台 AP。"}},
		"ap_state":          {[]string{"aps"}, field{"type": "string", "enum": []string{"Run", "Idle", "unknown"}, "description": "仅 aps，unknown 表示状态未确认。"}},
		"min_usage_percent": {[]string{"radios"}, field{"type": "integer", "minimum": 0, "maximum": 100, "description": "仅 radios，筛选实测信道利用率大于等于该百分比的射频。"}},
		"rssi_below":        {[]string{"clients"}, field{"type": "integer", "minimum": 1, "maximum": 255, "description": "仅 clients，筛选正值 RSSI 严格小于阈值的终端，采用控制器原始刻度。"}},
	}
}

// replay.Model owns authorization, pinned reads and evidence validation. Carry
// validated request metadata across its callback without mutating shared state.
type modelFilterKey struct{}

func filteredModel(item op.Operation) op.Operation {
	fields := modelSelectors()
	props, _ := item.InputSchema["properties"].(map[string]any)
	dependencies := make(map[string]any, len(fields))
	for name, field := range fields {
		props[name] = field.schema
		constraint := map[string]any{
			"properties": map[string]any{"table": map[string]any{"enum": field.tables}},
		}
		if !slices.Contains(field.tables, "clients") {
			constraint["required"] = []string{"table"}
		}
		dependencies[name] = constraint
	}
	item.InputSchema["dependentSchemas"] = dependencies
	validate := op.InputValidator(item.InputSchema)
	invoke := item.Invoke
	item.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := validate(args); err != nil {
			return nil, err
		}
		table, _ := args["table"].(string)
		if table == "" {
			table = "clients"
		}
		selectors := make(map[string]any)
		for name, field := range fields {
			if v, ok := args[name]; ok {
				if !slices.Contains(field.tables, table) {
					return nil, op.ErrArguments
				}
				selectors[name] = v
			}
		}
		if len(selectors) == 0 {
			return invoke(ctx, args)
		}
		filter, err := parseModelFilter(selectors)
		if err != nil {
			return nil, err
		}
		input := maps.Clone(args)
		for name := range selectors {
			delete(input, name)
		}
		doc, err := invoke(context.WithValue(ctx, modelFilterKey{}, filter), input)
		if err != nil {
			return nil, err
		}
		if err := preserveSelectors(doc, selectors, item.ID); err != nil {
			return nil, err
		}
		return doc, nil
	}
	return item
}

func preserveSelectors(doc, selectors map[string]any, operation string) error {
	actions, ok := doc["next_actions"].([]map[string]any)
	if !ok {
		return op.ErrResult
	}
	for _, action := range actions {
		next, ok := action["arguments"].(map[string]any)
		if !ok || action["operation"] != operation {
			return op.ErrResult
		}
		maps.Copy(next, selectors)
	}
	return nil
}

func parseModelFilter(args map[string]any) (modelFilter, error) {
	var f modelFilter
	raw, err := json.Marshal(args)
	if err != nil || json.Unmarshal(raw, &f) != nil {
		return f, op.ErrArguments
	}
	if _, ok := args["mac"]; ok && (f.MAC.IsZero() || !f.MAC.Unicast()) {
		return f, op.ErrArguments
	}
	if _, ok := args["ip"]; ok {
		if f.IP.Zone() != "" {
			return f, op.ErrArguments
		}
		f.IP = f.IP.Unmap()
		if !wireless.AssociationAddress(f.IP, f.IP.BitLen()).IsValid() {
			return f, op.ErrArguments
		}
	}
	return f, nil
}

func (f modelFilter) mac(m wireless.MAC) bool { return f.MAC.IsZero() || f.MAC == m }
func (f modelFilter) ip(v4, v6 netip.Addr) bool {
	return !f.IP.IsValid() || f.IP == wireless.AssociationAddress(v4, 32) || f.IP == wireless.AssociationAddress(v6, 128)
}
func (f modelFilter) conflict(c *wireless.IPConflict) bool {
	return (f.mac(c.OldMAC) || f.mac(c.NewMAC)) && f.ip(c.IP, c.IP)
}

func (f modelFilter) radio(id int) bool { return f.RadioID == 0 || f.RadioID == id }

type stationIP struct {
	v4, v6         netip.Addr
	state4, state6 wireless.AddressState
}

// Check known mismatches before recording uncertainty. For example, a
// different client's missing IPv4 address cannot invalidate an exact MAC hit.
func (w *modelWindow) station(ap string, radio int, addresses stationIP) bool {
	f := w.filter
	if radio > 0 && !f.radio(radio) || ap != "" && !w.matchAP(ap) {
		return false
	}
	if f.IP.IsValid() {
		addr, state := addresses.v4, addresses.state4
		if f.IP.Is6() {
			addr, state = addresses.v6, addresses.state6
		}
		addr = wireless.AssociationAddress(addr, f.IP.BitLen())
		switch {
		case state == wireless.AddressAbsent:
			return false
		case !addr.IsValid() || state != wireless.AddressPresent && state != "":
			w.gap("ip_unknown")
			return false
		case addr != f.IP:
			return false
		}
	}
	if f.APKey != "" && ap == "" {
		w.gap("ap_key_unknown")
		return false
	}
	if f.RadioID != 0 && radio <= 0 {
		w.gap("radio_id_unknown")
		return false
	}
	return true
}

func (w *modelWindow) matchInventory(ap *wireless.AccessPoint) bool {
	f := w.filter
	if !w.matchAP(ap.Name) || !ap.MAC.IsZero() && !f.mac(ap.MAC) || ap.IP.IsValid() && !f.ip(ap.IP, ap.IP) {
		return false
	}
	if state := publicAPState(ap.State); f.APState != "" && state != "unknown" && state != f.APState {
		return false
	}
	if !f.MAC.IsZero() && ap.MAC.IsZero() {
		w.gap("ap_mac_unknown")
		return false
	}
	if f.IP.IsValid() && !ap.IP.IsValid() {
		w.gap("ip_unknown")
		return false
	}
	return true
}
