package cli

import "github.com/gatework/wireless/health"

const (
	apUsage        = "ap [AP名|IP|MAC|序列号]"
	apInvalidState = "--state 仅支持 idle 或 run"
	apUnverified   = "待核实"
	apFlagState    = "按当前状态筛选，支持 idle 或 run"
	apFlagAbnormal = "按启用的巡检规则筛选未运行、Echo 丢失偏高、射频 Down 或信道繁忙的 AP，另含已核实的主备角色冲突"
	apLong         = `按 AP 名、IP、MAC 或序列号查找 AP。详情先列出结论、证据、主备关系和影响，再展示射频、BSS 与终端。
名称匹配多台不同 AP 时先列出候选和复查命令，添加 --verbose 展开详情。
--state 按实际状态筛选。--abnormal 使用巡检策略中的 AP 和射频规则，另含同批次同一 AP 双主或双备的角色冲突。
筛选可以叠加。仅见备端不能判定冲突，主备双方已核实的告警均纳入筛选。筛选缺证时保留已确认的结果并返回不完整状态。
文本模式仅比较同一控制器、同一 AP 近 7 天的可信历史。固定快照不读取其他批次。
JSON 保留原有 AP 列表或详情结构，筛选参数仅改变结果范围。`
	apExamples = `  wireless ap --state idle     # 仅列出当前处于 Idle 的 AP
  wireless ap --abnormal       # 按巡检策略找出异常 AP
  wireless ap AP-1F-01         # 诊断、主备、历史、射频和终端
  wireless ap AP-1F-01 --weak 20`
)

const (
	apConclusion          = "结论  %s\n"
	apEvidence            = "证据  %s  状态 %s  %s\n"
	apPeerLine            = "主备  %s\n"
	apImpactLine          = "影响  本控制器观测到的关联终端 %s，BSS %s。实际受影响人数待核实。\n"
	apHistoryLine         = "历史  %s\n"
	apAdviceLine          = "建议  %s\n      %s\n\n"
	apNoState             = "AP 状态待核实"
	apAdminEnabled        = "仅管理启用"
	apAdminDisabled       = "仅管理停用"
	apMissingMeasurements = "部分 AP 巡检证据不足，告警待核实"
	apIdentityConflict    = "AP 或射频标识冲突，归属待核实"
	apRoleConflict        = "主备角色冲突"
	apRoleClaims          = "%s 和 %s 均报告 %s，无法判定活动隧道"
	apNoAlerts            = "当前可核实项目未触发 AP 告警"
	apNoPolicy            = "巡检策略不可用，告警待核实"
	apOffline             = "AP 未运行（Idle）"
	apEchoAlert           = "Echo 丢失 %s"
	apRadioBusy           = "射频 %s 信道繁忙 %s"
	apRadioDown           = "射频 %s Down"
	apPeerAlert           = "对端 %s 报告%s"
	apEvidenceEcho        = "Echo 丢失 %d/%d"
	apMissingEcho         = "Echo 丢失待核实"
	apMissingRadios       = "，射频状态或利用率缺测"
	apTunnelReason        = "，隧道断开原因 %s"
	apActivePeer          = "主隧道 %s，备隧道 %s"
	apIdlePeer            = "两端均为 Idle（%s、%s），无法判定活动隧道"
	apNoPeer              = "本端 %s，对端待核实"
	apHistorySamples      = "%s，近 7 天内可比样本 %d 次，当前状态首次观测 %s"
	apHistoryRun          = "，上次观测到 Run %s"
	apCheckID             = "先核对控制器、AP 序列号和射频编号，再判断业务影响。"
	apCheckIdle           = "核对是否计划停用，再检查供电、交换机端口和 AP 到 AC 的连通性。"
	apCheckPersistent     = "与资产清单和维护记录核对是否仍在用，确认后再安排现场排查。"
	apCheckFlapping       = "对照上下线时间查供电、上联端口和隧道日志。"
	apCheckEcho           = "检查 AP 到控制器的上联丢包，并在下一次采样比较 Echo 计数。"
	apCheckRadio          = "先核对射频是否计划关闭，再复查信道利用率和同频干扰。"
	apCheckRoutine        = "对照同范围巡检结果，补齐缺失的状态和测量。"
	apCheckPeer           = "核对两端 AP 的序列号与主备角色，再检查对端告警。"
	apCheckRole           = "核对两端的 AP 隧道角色、时间和切换日志，再确认实际承载端。"
)

var apProblemColumns = []string{"控制器", "AP", "状态", "隧道角色", "终端", "历史", "判断依据"}

var apHistoryLabels = map[health.APHistoryClass]string{
	health.APUnverified:     apUnverified,
	health.APRecentlyIdle:   "新近离线",
	health.APPersistentIdle: "持续离线",
	health.APFlapping:       "反复上下线",
	health.APRecovered:      "观测到重新 Run，风险恢复待复验",
	health.APObservedRun:    "多次观测均为 Run",
}
