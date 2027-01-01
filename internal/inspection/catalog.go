// Package inspection declares the read-only wireless contract shared by
// Cobra, the linked Go catalog and the MCP transports.
package inspection

import (
	"context"
	"strings"

	nboot "github.com/gatework/netops/v2/bootstrap"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/wireless/inspect"
)

type object = map[string]any

// Spec contains only wire metadata until a caller binds an environment.
type Spec struct {
	Name, Description  string
	Required, Optional string
	schema             func() object
	run                func(context.Context, *inspect.Reader, inspect.Query) (result, error)
}

type result struct {
	value      any
	scope      inspect.Scope
	next       int
	gaps, refs []string
	single     any
	hasRows    bool
	empty      bool
}

func declare[T any](name, description, required, optional string, read func(*inspect.Reader, context.Context, inspect.Query) (inspect.Page[T], error)) Spec {
	return Spec{Name: name, Description: description, Required: required, Optional: optional,
		schema: op.ResultSchemaFor[inspect.Page[T]],
		run: func(ctx context.Context, r *inspect.Reader, q inspect.Query) (result, error) {
			p, err := read(r, ctx, q)
			if err != nil {
				return result{}, err
			}
			out := result{value: p, scope: p.Scope, gaps: p.Gaps, next: p.NextOffset, refs: []string{}}
			for _, ref := range p.Observations {
				if ref.ID != "" {
					out.refs = append(out.refs, ref.ID)
				}
			}
			out.hasRows = len(p.Rows) > 0
			out.empty = p.Total == 0
			if p.Total == 1 && len(p.Rows) == 1 && (p.Unique == nil || *p.Unique) {
				out.single = p.Rows[0]
			}
			return out, nil
		}}
}

// ControllerList discovers authorized collection references without reading device replies.
func ControllerList() Spec {
	return declare("controller.list", "列出授权控制器和各维度的最近尝试、可用批次及回退状态，可按管理 IP 精确查找。", "", "device_key mgmt_ip", (*inspect.Reader).Controllers)
}

// AssessmentList discovers saved decisions under the current device filter.
func AssessmentList() Spec {
	return declare("assessment.list", "列出授权范围内有已保存巡检结论的批次。", "", "device_key", (*inspect.Reader).Assessments)
}

// CollectionResolve supplies the same batch decision to CLI shortcuts and machine clients.
func CollectionResolve() Spec {
	return declare("collection.resolve", "按目标查询选择授权控制器共有的可用批次。仅 recommended=true 时自动使用该 collection_id，时间为原始观测时间。", "operation", "device_key rule", (*inspect.Reader).ResolveCollection)
}

// AccessPointList uses the standard ap.list scope and result permissions.
// Only standalone target resolution supplies a pre-pagination filter.
func AccessPointList(match func(inspect.AccessPoint) bool) Spec {
	read := (*inspect.Reader).AccessPoints
	if match != nil {
		read = func(r *inspect.Reader, ctx context.Context, q inspect.Query) (inspect.Page[inspect.AccessPoint], error) {
			return r.MatchAccessPoints(ctx, q, match)
		}
	}
	return declare("ap.list", "按编号或 IP 定位 AP，先对账再分页。仅 unique=true 可认定唯一命中，指定控制器保留备机记录。", "collection_id", "device_key ap_id ap_ip inventory_only", read)
}

// Specs is the complete list of atomic offline reads.
func Specs() []Spec {
	const batch = "collection_id"
	const byAP = "device_key ap_key radio_id"
	return []Spec{
		declare("coverage", "按授权控制器核对各维度的最近尝试、观测、回退和有效期。只读本地记录。", "", "device_key", (*inspect.Reader).Coverage),
		declare("redundancy", "核对同批 AP 主备、同角色冲突与单侧观测，按已声明的单 AC、堆叠或双 AC 对照实际对端。默认优先选择授权范围内完整清单，单侧可见不能证明失去保护。", "", batch, (*inspect.Reader).Redundancy),
		ControllerList(),
		CollectionResolve(),
		declare("controller.get", "核对指定批次的一台控制器、容量、许可证和各维度覆盖。", "collection_id device_key", "", (*inspect.Reader).Controller),
		AccessPointList(nil),
		declare("ap.peers", "核实该 AP 在授权控制器中的主备隧道关系和全局计数依据，不能推断整机角色。", "collection_id device_key ap_key", "", (*inspect.Reader).APPeers),
		declare("ap.check", "对账同一控制器的 AP 配置与运行清单，按 AP 键核对登记、CAPWAP 状态、分组和型号。仅配置中出现不等于离线。", "collection_id device_key", "ap_key", (*inspect.Reader).CheckAPs),
		declare("ap.get", "按设备键和 AP 键核对单台 AP 及其终端统计。", "collection_id device_key ap_key", "", (*inspect.Reader).AccessPoints),
		declare("radio.list", "查询射频、信道、带宽、利用率与噪声。缺测值为 null。", batch, byAP, (*inspect.Reader).Radios),
		declare("bss.list", "按控制器、AP 或射频列出 BSSID 与 VLAN。", batch, byAP, (*inspect.Reader).Networks),
		declare("config.aps", "从单台控制器固定配置发现已声明及组内 AP、组归属和射频覆盖编号，不能证明已上线。", "collection_id device_key", "", (*inspect.Reader).ConfiguredAPs),
		declare("config.services", "分页读取固定配置中的无线服务模板、启用状态、VLAN、认证方式及配置链缺口，隐藏名称和凭据。", "collection_id device_key", "", (*inspect.Reader).Services),
		declare("radio.check", "核对一个 AP 的射频配置来源、启用状态、固定信道和带宽与运行值，区分自动选择与缺测。", "collection_id device_key ap_key", "radio_id", (*inspect.Reader).CheckRadios),
		declare("service.check", "按完整 BSSID 核对服务模板与实际广播的 SSID、VLAN 和认证设置，保留绑定来源。", "collection_id device_key target", "", (*inspect.Reader).CheckService),
		declare("client.list", "查询接入终端，可按 AP、射频、IP、MAC 或弱信号筛选。", batch, byAP+" target weak", (*inspect.Reader).Clients),
		declare("client.associations", "用完整 IP 或 MAC 定位所有候选接入关系，保留多重关联。", "collection_id target", "device_key", (*inspect.Reader).Associations),
		declare("client.diagnose", "按完整 IP 或 MAC 分层诊断。关联不唯一或证据不足时返回候选与缺口。", "collection_id target", "device_key", (*inspect.Reader).Diagnose),
		declare("auth.sessions", "查询独立的 802.1X 和 MAC 认证观测，可指定完整 MAC。", batch, "device_key target", (*inspect.Reader).Sessions),
		AssessmentList(),
		declare("risk.summary", "按规则、级别和核实状态汇总本批次的原始风险。待核实项仍计入，不代表确认故障。", batch, "device_key ap_key rule severity confirmation", (*inspect.Reader).RiskSummary),
		declare("risk.list", "按当前环境策略重新分析固定批次的风险和证据，不修改原评估。", batch, "device_key ap_key rule severity confirmation", (*inspect.Reader).Risks),
		declare("risk.compare", "复验两次已保存的巡检，识别新增、持续、恢复和不可比项。", "before after", "device_key rule", (*inspect.Reader).Compare),
	}
}

// Fields declares allowed query parameters in a deterministic order.
func (s Spec) Fields() []string {
	return strings.Fields(s.Required + " " + s.Optional + " limit offset")
}

// Field returns a fresh description so transport projections cannot change
// another request's validation.
func (s Spec) Field(name string) map[string]any {
	switch name {
	case "limit":
		return object{"type": "integer", "minimum": 1, "maximum": 100, "default": 50, "description": "每页 1 至 100 条"}
	case "offset":
		return object{"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "使用上一页 next_offset"}
	case "rule":
		if s.Name == "collection.resolve" {
			return object{"type": "string", "pattern": "^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,159}$", "description": "仅用于 risk.list 或 risk.summary，按具体规则选择必需的观测维度"}
		}
	case "operation":
		var names []string
		for _, spec := range Specs() {
			if len(inspect.PrimaryDimensions(spec.Name, "")) != 0 {
				names = append(names, spec.Name)
			}
		}
		return object{"type": "string", "enum": names, "description": "目标查询的短名称，例如 ap.list、client.associations 或 risk.summary"}
	case "mgmt_ip", "ap_ip":
		return object{"type": "string", "minLength": 2, "maxLength": 45, "description": "完整单播 IP 地址，不接受网段或范围"}
	case "ap_id":
		return object{"type": "integer", "minimum": 1, "maximum": 2147483647, "description": "AP 编号，跨控制器可能重复"}
	case "inventory_only":
		return object{"type": "boolean", "description": "只读 AP 清单，跳过终端表，终端数留空"}
	case "confirmation":
		return object{"type": "string", "enum": []string{inspect.ConfirmationObserved, inspect.ConfirmationNeedsVerification}, "description": "observed 为已观测规则条件，needs_verification 为待核实"}
	case "radio_id":
		return object{"type": "integer", "minimum": 1, "maximum": 2147483647, "description": "射频编号"}
	case "weak":
		return object{"type": "boolean", "description": "仅显示低于当前漫游阈值的已测终端"}
	case "severity":
		return object{"type": "string", "enum": []string{"info", "low", "medium", "high", "critical"}, "description": "风险严重性"}
	case "target":
		hint := "完整 IP 或单播 MAC"
		switch s.Name {
		case "service.check":
			hint = "bss.list 返回的完整 BSSID，不能传终端 MAC 或 SSID"
		case "auth.sessions":
			hint = "完整单播 MAC"
		}
		return object{"type": "string", "minLength": 1, "maxLength": 64, "description": hint}
	}
	desc := map[string]string{"device_key": "controller.list 返回的设备键", "ap_key": "ap.list 返回的 AP 键", "collection_id": "固定采集批次 ID", "rule": "完整规则 ID，如 wireless.radio_busy", "before": "前次巡检批次 ID", "after": "后次巡检批次 ID"}
	return object{"type": "string", "pattern": "^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,159}$", "description": desc[name]}
}

// Operation binds one read to its request-owned runtime.
func (s Spec) Operation(runtime Runtime) op.Operation {
	item := s.native(runtime)
	item.InputSchema, item.OutputSchema = s.inputSchema(runtime.Bound), s.schema()
	validate := op.InputValidator(item.InputSchema)
	properties, _ := item.OutputSchema["properties"].(object)
	properties["evidence"] = object{"type": "array", "items": object{"type": "string"}}
	properties["issues"] = object{"type": "array", "items": object{"type": "object", "additionalProperties": false, "required": []string{"code"}, "properties": object{"code": object{"type": "string"}}}}
	properties["next_actions"] = s.actionSchema(runtime.Bound)
	item.Invoke = func(ctx context.Context, args object) (object, error) {
		if err := validate(args); err != nil {
			return nil, err
		}
		return s.invoke(ctx, runtime, args)
	}
	return item.WithResultVersions(ResultVersion(s.Name))
}

// ResultVersion pins the same payload shape for registry calls and standalone
// CLI failures, including failures before any read can run.
func ResultVersion(name string) int {
	switch name {
	case "assessment.list", "redundancy":
		return 2
	default:
		return 1
	}
}

func (s Spec) inputSchema(bound bool) object {
	fields := object{}
	for _, name := range s.Fields() {
		fields[name] = s.Field(name)
	}
	if !bound {
		fields["environment"] = object{"type": "string", "pattern": nboot.EnvironmentNamePattern}
	}
	input := object{"type": "object", "properties": fields, "additionalProperties": false}
	if s.Required != "" {
		input["required"] = strings.Fields(s.Required)
	}
	return input
}
