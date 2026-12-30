package cli

const (
	msgDeviceKeyRequired = "可用 --ac 指定管理 IP 或设备短键"
	msgAPKeyRequired     = "可用 --ap 指定 AP 编号、IP 或 AP 短键"
	msgInspectDeviceKey  = "设备键，使用 inspect controller list --verbose 查看完整值"
	msgInspectAPKey      = "AP 键，使用 inspect ap list --verbose 查看完整值"
	compareHelp          = `省略批次号时，只核对最近两轮保存的巡检。每轮都需覆盖所选控制器且观测时间不重叠。
用 inspect assessment list 查看已保存巡检。固定复查和翻页需同时提供 --before 和 --after。`
	compareExamples = `  wireless inspect risk compare
  wireless inspect risk compare --select site=hq
  wireless inspect risk compare --before W1 --after W2`
	batchFlag = "采集批次号，省略时自动查找。用 inspect controller list 查看可用批次"
	batchHelp = `一次采集保存为一个批次，批次号用于重看当时的数据。
直接运行会在当前授权范围查找所需数据。各控制器有同一可用批次时自动选用。
批次不一致或有历史回退时会列出选择。只读本地历史，不会连接设备。
如需固定批次，用 inspect controller list 查到的批次号替换 BATCH。`
	batchAPExamples = `  wireless inspect ap list
  wireless inspect ap list --ap-id 10 --inventory-only
  wireless inspect ap list --select id=ac1 --limit 10
  wireless inspect ap get 10 --ac 198.51.100.1
  wireless inspect controller list
  wireless inspect ap list --collection-id BATCH --json`
	controllerHelp       = "批次号标识一次已保存的采集。各张表的可用批次可能不同，查询时只使用一批。"
	controllerExamples   = "  wireless inspect controller list\n  wireless inspect controller list --select id=ac1 --verbose"
	msgBatchSee          = "。可先运行 %s"
	msgBatchGuide        = "查看可用批次  %s\n"
	msgBatchNone         = "当前范围没有可用的采集批次。请核对环境、设备范围和所需数据是否已采集。\n"
	msgBatchInvalid      = "需要有效的采集批次号。可省略该参数自动查找"
	msgBatchChoose       = "所选 %d 台控制器的可用批次不一致、覆盖不全或发生历史回退。请选择一批查看，或用 --select 缩小范围。\n"
	msgPeerBatch         = "核对主备需要查看授权范围内 %d 台控制器的同批 AP 表。以下批次仅供复查，缺少对端记录时无法确认主备关系。\n"
	msgBatchCandidate    = "  %s  涉及 %d 台控制器  %s\n"
	msgMultipleAPMatches = "匹配到多台 AP。用 --ac 指定控制器，或加 --ap-ip 缩小范围。\n"
	msgBatchFallback     = "最近尝试缺证，使用较早观测"
	msgBatchIncomplete   = "只覆盖部分所需数据"
	msgBatchUsable       = "可用"
	msgBatchAuto         = "自动选用"
	msgBatchFixed        = "指定"
	msgBatchHeader       = "%s  共 %d 条  本页 %d 条\n"
	msgBatchSource       = "%s采集批次  %s  观测时间  %s\n"
	msgBatchAPs          = "AP 清单"
	msgBatchRadios       = "射频清单"
	msgBatchEmpty        = "此批次在当前条件下没有匹配记录。\n"
	msgBatchKeys         = "设备短键可配合 --ac 使用，AP 清单中的短键可配合 --ap 使用。--verbose 显示完整键。横线表示未核实。\n"
	msgBatchRadio        = "查看首条 AP 的射频  %s\n"
	msgBatchController   = "控制器清单  共 %d 台  本页 %d 台。表中序号对应下方采集批次，* 表示回退到较早观测。\n"
	msgBatchRef          = "  [%d] %s  %s\n"
	msgBatchFirst        = "查看这批 AP  %s\n"
	msgBatchStatus       = "核对本地采集情况  %s\n"
	msgBatchVerbose      = "设备短键可用于 --ac，--verbose 显示完整设备键。\n"
	msgBatchPartial      = "结果不完整（退出码 1），以下缺口会影响判断。\n"
	msgBatchAC           = "控制器详情"
	msgBatchClients      = "终端关联"
	msgBatchBSS          = "无线广播"
	msgBatchAuth         = "认证会话"
	msgBatchRisk         = "按当前策略复核的风险"
	msgInspectRiskPeer   = "核实本页第 %d 条 AP 的同批主备登记  %s\n"
	msgBatchNoRows       = "当前页缺少可核实的数据，无法确认对象是否存在。\n"
	msgInspectRoaming    = "查看本地漫游记录  %s\n"
	msgAPInventoryOnly   = "仅查看本批 AP 清单，跳过终端计数  %s\n"
)

var (
	headInspectAC          = []string{"控制器", "设备键", "AP", "终端", "AP 容量", "剩余许可"}
	headInspectClients     = []string{"设备键", "AP 键", "射频", "MAC", "IPv4", "IPv6", "VLAN", "信噪比 dB", "认证"}
	headInspectBSS         = []string{"设备键", "AP 键", "射频", "BSSID", "VLAN"}
	headInspectAuth        = []string{"设备键", "MAC", "认证", "初始 VLAN", "授权 VLAN", "关联核对"}
	headInspectRisk        = []string{"设备键", "对象", "级别", "核实状态", "检查项", "规则"}
	inspectSessionWords    = map[string]string{"unique": "匹配", "absent": "未见关联", "conflict": "关联冲突", "ambiguous": "关联歧义", "unverified": "待核实"}
	headInspectAP          = []string{"设备键", "AP 编号", "AP 地址", "状态", "射频", "终端", "AP 键"}
	headInspectRadio       = []string{"设备键", "AP 键", "射频", "频段", "状态", "信道", "带宽 MHz", "利用率 %", "噪声 dBm"}
	headInspectControllers = []string{"控制器", "设备键", "AP", "终端", "BSS", "802.1X", "MAC 认证", "配置", "IP 冲突", "黑名单"}
	inspectGapLabels       = map[string]string{
		"multiple_collections":         "本次查询涉及多个采集批次，请选择一批或缩小范围",
		"incomplete_coverage":          "部分控制器缺少本次所需的观测",
		"future_observation":           "观测时间晚于当前时间，请核对时钟",
		"collected_required":           "此查询需要实采证据，复用数据不能作为依据",
		"peer_unverified":              "当前授权范围内无法确认对端",
		"fleet_scope_required":         "判断重复 MAC 需要同批所有控制器的终端实采表，且至少有两台控制器",
		"roaming_history_required":     "判断乒乓漫游需要连续漫游历史，单次采集无法确认",
		"observation_unavailable":      "没有可用的观测记录",
		"observation_incomplete":       "部分观测不完整或已回退",
		"incomplete_access_points":     "AP 表不完整",
		"incomplete_clients":           "终端表不完整，无法确认终端数量",
		"observation_time_mismatch":    "观测时间无法对齐",
		"ambiguous_ap":                 "AP 身份有冲突",
		"ambiguous_access_points":      "AP 表身份有冲突",
		"ambiguous_clients":            "终端身份有冲突",
		"decode_warning_access_points": "AP 表存在解析提示",
		"decode_warning_clients":       "终端表存在解析提示，请复核终端数和关联明细",
		"client_evidence_unavailable":  "缺少可核实的终端表",
		"unverified_source":            "无法核实会话或终端记录的来源",
		"ambiguous_association":        "同一终端存在多条候选关联",
		"authenticator_unknown":        "无法确认终端认证方式",
		"association_conflict":         "会话与关联信息冲突",
		"signal_unavailable":           "缺少有效的终端信号测量",
	}
)

const (
	flagInspectAC         = "控制器管理 IP 或设备短键"
	flagInspectAP         = "AP 编号、IP 或 AP 短键"
	msgInspectOneValue    = "只接受一个目标，请使用位置参数或 --%s"
	msgInspectConflicting = "--%s 与 --%s 只能选一个"
	msgInspectNoAC        = "当前授权范围内未找到该控制器，请核对管理 IP 或设备短键。\n"
	msgInspectChooseAC    = "范围内有 %d 台控制器，列出前 %d 台。用 --ac 指定管理 IP，或复制对应的命令。\n"
	msgInspectACPick      = "  %s  %s\n"
	msgInspectControllers = "。可用 inspect controller list 查看控制器"
	msgInspectAPUnknown   = "AP 表存在缺口，无法确认唯一目标。请先核对清单或用 --ac 限定控制器。\n"
	msgInspectNoAP        = "该批次在当前范围内未找到匹配的 AP，请核对 AP 编号、IP 或短键。\n"
	msgInspectChooseAP    = "匹配到 %d 条 AP，列出前 %d 条。用 --ac 限定控制器或复制对应的命令。\n"
	msgInspectAPPick      = "  控制器 %s  AP 编号 %s  地址 %s  状态 %s\n"
	msgInspectAPList      = "核对 AP 清单  %s\n"
	msgInspectAPGet       = "查看单台 AP（可替换为任一 AP 短键）  %s\n"
	msgInspectClients     = "查看关联终端  %s\n"
	msgInspectRadios      = "查看射频  %s\n"
	msgInspectBSS         = "查看无线广播  %s\n"
	apGetExamples         = "  wireless inspect ap get 10\n  wireless inspect ap get 10 --ac 198.51.100.1\n  wireless inspect ap get 192.0.2.21"
	controllerGetExamples = "  wireless inspect controller get 198.51.100.1\n  wireless inspect controller get --select id=ac1"
)

const (
	msgRiskSummary = "按当前策略汇总的风险"
	msgAPPeers     = "AP 隧道关系（仅限当前授权范围）"
)

var (
	headCollectionChoices = []string{"批次 ID", "观测时间", "维度齐全的控制器数", "建议选用", "覆盖情况"}
	headRiskSummary       = []string{"级别", "核实状态", "告警数", "检查项", "规则"}
	headAPPeers           = []string{"设备键", "AP 键", "状态", "隧道角色", "关系", "计入全局", "对端设备键", "对端 AP 键", "对端状态", "对端隧道角色"}
	peerRelations         = map[string]string{"paired": "主备配对", "shared_idle": "共同登记", "role_conflict": "角色冲突", "unverified": "待核实"}
	inspectConfirmation   = map[string]string{"observed": "已观测", "needs_verification": "待核实"}
)
