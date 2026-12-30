package cli

import (
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless/health"
)

const (
	longHealth = `按值班处置顺序查看巡检结果。默认读取所选控制器的本地证据，列出前 10 组。
--focus、--severity、--detail 和 --limit 只改变文本视图。JSON、保存的结果和
--fail-on 始终使用所选范围内的全部原始告警。缺证、待核实均不能证明恢复。
需要保存巡检时，用 --dry-run 预览所选设备与维度。授权后用 --collect 和 --select 或 --all。
预览指定的缓存复用期限时，请同时使用 --collect --dry-run --max-age，预览不连接设备。
保存两轮后用 inspect risk compare 复验。常规调度单独管理。`
	healthExamples = `  wireless health
  wireless health --focus ap --severity high --detail
  wireless health --focus redundancy
  wireless health --focus evidence --detail
  wireless health --fail-on high --json
  wireless health --dry-run --select site=hq
  wireless health --collect --select site=hq`

	flagHealthPreview        = "离线预览保存一轮巡检的采集范围，需 --select 或 --all，不连接设备"
	msgHealthAll             = "--all 需要配合 --dry-run 预览或 --collect 采集"
	msgHealthPreviewConflict = "巡检预览不能与 --live 或 --snapshot 同用"
	msgHealthPreview         = "巡检预览 · 不连接设备，不保存结果。正式巡检会读取运行数据和配置，并在本地保存证据与评估。\n"
	msgHealthPreviewReuse    = "允许复用缓存，复用的观测不能作为新一轮独立证据。\n"
	msgHealthPreviewEmpty    = "未匹配到控制器，请核对环境与筛选条件。\n"
	msgHealthPreviewNext     = "共 %d 台 AC。取得采集授权后使用 --collect，去掉 --dry-run。两轮巡检需保持相同范围。\n"

	flagDetail           = "逐条展示原始证据和核实建议，配合 --limit 0 展开全部"
	flagFailOn           = "所选范围内任一告警达到级别即触发监控阈值（info/low/medium/high/critical）"
	flagHealthFocus      = "文本聚焦 ap、redundancy、rf、client、auth、security 或 evidence"
	flagHealthSeverity   = "文本只显示指定原始级别（info/low/medium/high/critical）"
	msgShift             = "值班巡检  %d 台 AC  原始告警 %d  严重 %d  高 %d  中 %d  低 %d  提示 %d\n"
	msgWork              = "当前分组  优先处理 %d  重点关注 %d  建议优化 %d  待核实 %d\n"
	msgShiftCoverage     = "规则 × AC  已运行 %d  跳过 %d（含漫游历史不足 %d）  失败 %d  禁用 %d\n"
	msgShiftIncomplete   = "已运行中有 %d 项证据不全，未测对象不能判定正常。\n"
	msgShiftPending      = "待核实  AP 未运行 %d 条，涉及 %d 台 AP。请核对双端登记、预部署和停用记录。\n"
	msgThreshold         = "达到 --fail-on %s 阈值，按全部原始告警判定。\n"
	msgHealthMatched     = "当前筛选命中 %d 组、%d 条原始告警。\n"
	msgHealthNoHit       = "当前筛选没有匹配告警，其他类别和未评估对象仍需单独核对。\n"
	msgHealthNone        = "可评估范围内未发现告警。\n"
	msgHealthEmpty       = "值班巡检  %d 台 AC  无法评估，缺少可用的规则结果，不能判断是否正常。\n"
	msgMoreIssues        = "已显示 %d/%d 组，其余 %d 组可用 --limit 0 展开。\n"
	msgMoreDetails       = "已显示 %d/%d 条，使用 --limit 0 展开全部原始告警。\n"
	msgIssueDetail       = "\n[%s · %s] %s  %s\n  %s  %s\n"
	msgIssueActual       = "  实际 %s  预期 %s  %s\n"
	msgIssueTrace        = "  证据 %s\n"
	msgIssueHistory      = "  AP 历史 %s  连续样本 %d  最近 Run %s\n"
	msgIssueNext         = "  核实方法  %s\n"
	msgSharedIdle        = "  两端均为空闲登记，无法从登记判断主备角色。\n"
	msgIdleState         = "Idle（上线意图待核实）"
	msgHealthStep        = "下一步  %s\n"
	msgHealthCheck       = "核对证据  %s\n"
	msgBaselineNone      = "当前范围没有已保存的巡检基线，暂不能判断新增或恢复。\n"
	msgBaselineUnknown   = "未能核实巡检基线，仅展示本次证据。\n"
	msgBaselineFixed     = "固定快照回放，仅展示快照内证据。\n"
	msgBaselineSaved     = "已保存巡检批次 %s。核对基线与复验条件  %s\n"
	msgBaselineSkipped   = "已保存巡检批次 %s。本轮没有完成任何检查，不能用作复验基线。核对采集覆盖  %s\n"
	msgBaselineCount     = "可见 %d 个已保存巡检批次，尚未比较。复验入口  %s\n"
	msgBaselinePartial   = "本批证据不完整或复用了缓存。缺少独立观测的检查不能确认恢复。\n"
	msgShiftClock        = "有 %d 项跨表检查缺少时间或超出比较窗口，相关告警列为待核实。\n"
	msgIssueClock        = "  缺少观测时间或相隔超过 30 分钟，请核对同轮采样。\n"
	msgEvidenceRadio     = "射频状态或测量不足"
	msgEvidenceEcho      = "AP 回显统计不足"
	msgEvidenceAdmission = "终端准入或会话依据不足"
	msgEvidenceIdentity  = "身份或测量依据不足"
	msgEvidenceTable     = "表缺失或不完整"
	msgEvidenceClean     = "已启用的规则没有报告证据缺口。\n"
	msgEvidenceMissing   = "采集或样本不足"
	msgEvidenceRoaming   = "漫游历史不足"
	msgEvidenceClock     = "时间未知或相隔超过 30 分钟"
	msgEvidenceFailed    = "规则执行失败"
	msgEvidenceSource    = "观测时间未知"
	msgEvidenceDetail    = "  %s  %s  %s  %s\n"
	msgAPImpact          = "%d AP"
	msgACImpact          = "%d AC"
	msgHealthHistory     = "本地漫游历史"
	msgRoleCheck         = "主备核对  已配对 %d  空闲双登记 %d  未配对备隧道 %d  同角色冲突 %d 对\n"
	msgMoreRoles         = "已显示 %d/%d 项隧道关系，使用 --limit 0 展开。\n"
	msgRoleNoAlert       = "当前筛选没有重复 MAC 告警。隧道关系需单独核对。\n"
	msgRoleHint          = "仅按同批次、同硬件和有效时间窗配对。未配对不代表对端故障。\n"
	msgRolePair          = "  %s  %s / %s  %s\n"
	msgRoleConflict      = "同角色待核实"
	msgRoleUnpaired      = "备侧待核实"
	msgRoleIdle          = "空闲双登记"
	msgRoleOK            = "主 / 备"
)

var (
	headHealthSummary = []string{"处置", "级别", "规则", "原始", "涉及", "入口"}
	headEvidence      = []string{"规则", "缺证 AC", "依据"}
	priorityWords     = map[health.Priority]string{
		health.PriorityAct: "优先处理", health.PriorityWatch: "重点关注", health.PriorityImprove: "建议优化", health.PriorityVerify: "待核实",
	}
)

// Keep labels short enough to scan on a console. The immutable detail still
// carries the full original title and the rule ID.
var shiftRules = map[assess.RuleID]struct{ focus, title, check string }{
	health.RuleAPNotRunning:     {"ap", "AP 未处于 Run 状态", "核实登记用途、最近 Run 和对端记录，再查供电、上联与隧道。"},
	health.RuleAPEchoLoss:       {"ap", "AP 隧道 Echo 丢失", "对照请求样本、上联丢包和 AP 重启时间。"},
	health.RuleLicenseLow:       {"ap", "AP 许可余量不足", "核对许可总数、剩余量及扩容计划。"},
	health.RuleRadioDown:        {"rf", "运行 AP 射频 Down", "核对射频启用配置与运行状态，确认是否计划关闭。"},
	health.RuleRadioBusy:        {"rf", "信道繁忙", "核对同射频关联量、噪声与低质量样本。"},
	health.RuleCoverageHole:     {"rf", "弱信号集中且缺邻居", "核对测量分母、邻近 AP 和实际覆盖。"},
	health.RuleStickyClients:    {"client", "疑似粘滞终端", "核对候选 AP、信号和实际漫游轨迹。"},
	health.RulePoorQualityShare: {"rf", "中差质量终端占比高", "按 AP 对照有效样本、低分原因和繁忙时段。"},
	health.RuleCochannel:        {"rf", "同频密集或信道重叠", "对照 AP 组和实际空间复用，不能仅凭同频判断干扰。"},
	health.RuleBandImbalance:    {"rf", "2.4G 终端占比高", "核对双频能力、频段分布与引导策略。"},
	health.RulePolicyConflict:   {"rf", "漫游策略冲突", "核对 AP 生效策略的来源及阈值。"},
	health.RulePingPong:         {"client", "终端乒乓漫游", "检查采样间隔、往返 AP 和切换前后信号。"},
	health.RuleClientNoIPv4:     {"client", "已关联但无 IPv4", "核对终端是否需要 IPv4，再查授权 VLAN 和地址分配。"},
	health.RuleRecentConflicts:  {"client", "近期 IP 冲突记录", "对照关联时间和不同 MAC 的地址占用，历史记录不证明当前冲突。"},
	health.RuleClientNoSession:  {"auth", "缺少认证会话", "核对认证方式、会话时窗及授权 VLAN。"},
	health.RuleDuplicateMAC:     {"redundancy", "跨 AC 重复 MAC", "对照主备副本、AP、BSSID、地址和漫游时间。"},
	health.RuleSharedKeyOnly:    {"security", "仅预共享密钥接入", "核对服务模板、用途和准入要求。"},
	health.RuleLegacySecurity:   {"security", "启用 TKIP/WPA", "核对广播模板与终端兼容性。"},
}

const (
	msgObservationWindow  = "观测时间  %s\n"
	msgObservationUnknown = "未取得可核实的观测时间。\n"
	msgObservationStale   = "证据提醒  过期 %d 台  存在历史回退 %d 台  最近尝试失败 %d 台\n"
	msgMoreGaps           = "已显示 %d/%d 项证据缺口，使用 --limit 0 展开。\n"
)
