package cli

import (
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/wireless"
)

const (
	msgDutyBack         = "/退"
	msgDutyReuse        = "/复"
	msgCoverageExpand   = "退表示回退，复表示复用。查看本页的实际观测、最近尝试与有效期  %s\n"
	msgCoverageScope    = "采集覆盖 · %s · 授权范围 %d 台 AC，本页 %d 台。有效期从原始观测起算。\n"
	msgCoverageTotals   = "本页各维度  有效 %d · 已过期 %d · 未采 %d · 不可用 %d · 时间待核 %d（其中回退 %d，复用 %d）\n"
	msgCoverageFailure  = "各项最近尝试  %s（%s）· 本页 %d 台 AC，%d 项未完成\n"
	msgCoverageClock    = "时间待核的项目需先检查观测时间、时钟与有效期，已从补采建议中排除。\n"
	msgCoverageHistory  = "查看已保存的巡检基线  %s\n"
	msgCoverageHealth   = "预览新一轮巡检（%d 台 AC，含配置，仅预览）  %s\n"
	msgCoverageRepair   = "先预览补采缺口（%d 台 AC，每台 %d 项，不保存巡检结论）  %s\n"
	msgCoverageDevice   = "\nAC %s  %s\n"
	msgDutyFallback     = "回退"
	msgDutyReused       = "复用"
	msgDutyFailed       = "失败/"
	msgDutyUnknown      = "没有覆盖授权范围的同批 AP 证据，主备关系待核实。\n查看采集覆盖  %s\n"
	msgDutyAttempt      = "最近尝试  %s · %d/%d 台 AC · 失败 %d\n"
	msgDutyBatch        = "主备核对  批次 %s · %d/%d 台 AC\n"
	msgDutyHistorical   = "历史回放，仅描述当时的登记关系。\n"
	msgDutyExpired      = "观测已过期。\n"
	msgDutySummary      = "观测时间  %s 至 %s\nAP 记录 %d，核对后 %d，归并 %d\n"
	msgDutyPairs        = "主备配对 %d 对 · 同角色冲突 %d 对 · 共同登记 %d 台\n仅见主 %d 台 · 仅见备 %d 台 · 关系待核 %d 台\n"
	msgDutyOneSide      = "单侧可见无法确定是否配置了主备，不能据此判定失去保护。\n"
	msgDutyExpectations = "按当前声明核对本批 AP 隧道。单侧观测不能证明失去保护。\n"
	msgDutyExpected     = "  %s %s · %s · %s\n"
	msgDutyDifferences  = "    组内配对 %d 对 · 同角色冲突 %d 对 · 意外对端 %d 对 · 待核实 %d 条\n"
	msgDutySample       = "  %s  AC %s / AP %s  %s  %s\n"
)

var (
	dutyMode           = map[string]string{"single": "单 AC", "stack": "堆叠逻辑入口", "dual": "双 AC"}
	dutyExpectedReason = map[string]string{
		"single_entry":              "按单一管理入口核对，无需跨 AC 配对",
		"paired":                    "运行中的 AP 均在声明的两端配对",
		"role_conflict":             "同一 AP 两端角色相同，核对双方隧道角色",
		"unexpected_peer":           "配对出现在声明范围外，核对实际对端和设备分组",
		"scope_incomplete":          "当前可见范围不足，核对授权范围和同批采集覆盖",
		"peer_unverified":           "未核实对端，核对 AP 登记和同批隧道角色",
		"no_running_ap":             "未见运行中的 AP，核对 AP 登记状态",
		"observation_time_mismatch": "采样时间无法对齐，核对同批 AP 表的采集时间",
		"latest_incomplete":         "最近批次不完整，核对最新采集覆盖",
		"stale_evidence":            "证据已过期，核对最新采集覆盖",
		"missing_freshness":         "观测有效期未知，核对采集策略",
		"future_observation":        "观测时间超前，核对采集端时钟",
		"partial_inventory":         "本批清单不全，核对采集覆盖",
	}
	dutyExamples     = map[string]string{"coverage": "  wireless coverage\n  wireless coverage --select id=ac1", "redundancy": "  wireless redundancy\n  wireless redundancy --json"}
	headDutyCoverage = []string{"维度", "时效", "来源", "最近尝试", "失败原因", "实际观测", "有效期"}
	dutyState        = map[string]string{"fresh": "有效", "missing": "未采", "failed": "不可用", "stale_evidence": "已过期", "missing_freshness": "时效待核", "future_evidence": "时钟异常"}
	dutySource       = map[cache.Source]string{cache.SourceCollected: "实采", cache.SourceReused: msgDutyReused}
	dutyDimension    = map[evidence.Dimension]string{wireless.DimensionAccessPoints: "AP/射频", wireless.DimensionClients: "终端", wireless.DimensionDot1X: "802.1X", wireless.DimensionMAC: "MAC 认证", wireless.DimensionBSS: "BSS", wireless.DimensionConflicts: "IP 冲突", wireless.DimensionBlocked: "黑名单", wireless.DimensionConfiguration: "配置"}
)

var coverageFailureHints = map[failure.Code]string{
	failure.CodeUnreachable: "先核对采集端能否通过办公网或 VPN 访问管理网。连接失败无法证明 AC 或 AP 离线。",
	failure.CodeTimeout:     "先核对超时的采集范围、登录和命令时限。已完成的项目无需重复补采。",
	failure.CodeHostKey:     "先通过可信渠道核验控制器主机密钥。",
	failure.CodeLocked:      "账号已锁定，停止重试并联系管理员。",
	failure.CodeAuth:        "先核对当前环境使用的设备账号及授权，避免重复登录。",
	failure.CodeNoCreds:     "请检查当前环境的设备凭据来源。",
}
