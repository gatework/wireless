package cli

import "github.com/gatework/wireless/diagnose"

const (
	exampleClient          = "  wireless client 0200-5e10-0001 --symptom slow\n  wireless client alice --symptom connect\n  wireless client 192.0.2.10 --symptom roam --since 2h"
	flagClientSymptom      = "按报障现象排列文本诊断，支持 auto、slow、connect、disconnect、roam、address。JSON 保持原顺序"
	errClientSymptom       = "--symptom 可选 auto、slow、connect、disconnect、roam、address"
	msgClientMany          = "命中 %d 条关联记录，无法唯一定位报障终端。请按完整 MAC 和控制器（--select）缩小范围。\n"
	msgClientMissing       = "当前所选证据中未找到匹配的终端关联，无法确认终端是否离线。\n"
	msgClientOtherEvidence = "相关线索    认证会话 %d 条，历史 IP 冲突 %d 条，黑名单 %d 条。请核对时间和 MAC，不能据此认定当前关联。\n"
	msgClientNeedIdentity  = "下一步    请核对报障时使用的 MAC、控制器范围和观测时间。\n"
	msgClientNoSession     = "认证    当前证据未显示匹配会话\n"
	msgClientPriority      = "优先结论    %s · %s  %s\n"
	msgClientConfirmed     = "证据        已核实  %s  AP %s / Radio %s，RSSI %s，信道利用率 %s\n"
	msgClientInference     = "            有依据推断  %s\n"
	msgClientPending       = "            待核实  %s\n"
	msgClientImpact        = "影响        同射频 %d 台（含本机）%s，%s\n"
	msgClientNoPeers       = "影响        同射频样本不完整或时间无法对齐，无法比较其他终端。\n"
	msgClientPeerScores    = "其余 %d 台中可评分 %d 台，平均质量 %.0f 分，弱信号 %d/%d（RSSI < %d）"
	msgClientNoScores      = "其他终端缺少有效信号数据，无法比较质量"
	msgClientOnly          = "未见其他终端，无法判断影响范围"
	msgClientBusy          = "，信道忙碌"
	msgClientUsageMissing  = "，信道利用率未知"
	msgClientNext          = "下一步      %s\n            %s\n\n"
	nextHistory            = "按完整 MAC 核对报障时段的历史关联。"
	nextCompare            = "对照服务 AP 的射频利用率和其他终端。"
	nextIdentity           = "按 MAC 核对认证会话、授权 VLAN 和黑名单。"
	nextAddress            = "核对地址归属、冲突时间和网关所在 VLAN。"
	nextRoaming            = "对照相邻采样，区分重新关联和跨 AP 移动。"
	labelConfirmed         = "已核实"
	labelInferred          = "有依据推断"
	labelPending           = "待核实"
	msgClientNoLead        = "未发现足以解释该现象的直接证据。"
	msgClientNoTrack       = "缺少连续轨迹，无法核对报障时段的移动。"
	msgClientTrackGap      = "轨迹有采样缺口，仅能比较连续片段。"
	msgClientPartial       = "部分观测不完整，请核对下方缺失项。"
	msgClientModel         = "可能与%s有关"
	msgClientLinkLocal     = "终端报告了 IPv4 链路本地地址，请核对 DHCP 租约。"
	msgClientRoamEvents    = "历史记录中有 %d 次关联变化"
	msgClientRoamReturn    = "历史轨迹中检测到 %d 次快速返回"
	msgClientRoamBurst     = "历史轨迹中出现短时密集漫游"
)

var clientSymptoms = map[diagnose.Symptom]string{
	diagnose.SymptomAuto: "自动排查", diagnose.SymptomSlow: "网速慢",
	diagnose.SymptomConnect: "连接失败", diagnose.SymptomDisconnect: "掉线",
	diagnose.SymptomRoam: "漫游异常", diagnose.SymptomAddress: "地址异常",
}

// Unknown findings cannot acquire the status of a verified fact by default.
var leadBasis = map[diagnose.Code]string{
	diagnose.CodeBlocked:           labelConfirmed,
	diagnose.CodeNoSession:         labelConfirmed,
	diagnose.CodeVLANMismatch:      labelConfirmed,
	diagnose.CodeNoIPv4:            labelConfirmed,
	diagnose.CodeLinkLocal:         labelConfirmed,
	diagnose.CodeConflicts:         labelConfirmed,
	diagnose.CodeAPRebooted:        labelConfirmed,
	diagnose.CodeQuality:           labelInferred,
	diagnose.CodeSticky:            labelInferred,
	diagnose.CodeCoverageGap:       labelInferred,
	diagnose.CodePolicy:            labelInferred,
	diagnose.CodeEchoLoss:          labelInferred,
	diagnose.CodeLegacyPHY:         labelInferred,
	diagnose.CodeElsewhere:         labelInferred,
	diagnose.CodePingPong:          labelInferred,
	diagnose.CodeDuplicateIP:       labelInferred,
	diagnose.CodeRandomizedMACAuth: labelInferred,
}

var clientPending = map[diagnose.Symptom]string{
	diagnose.SymptomAuto:       "报障时间是否与本次观测一致。",
	diagnose.SymptomSlow:       "同时段其他终端的实际网速及重传情况。",
	diagnose.SymptomConnect:    "报障时的认证返回结果和授权 VLAN。",
	diagnose.SymptomDisconnect: "掉线时刻是否伴随 AP 重启或重新关联。",
	diagnose.SymptomRoam:       "报障时的移动路径和候选 AP 覆盖。",
	diagnose.SymptomAddress:    "对应 VLAN 的 DHCP 租约、网关及冲突时间。",
}

const (
	msgLookupScope   = "查询范围  已读取 %d/%d 台控制器\n"
	msgLookupMiss    = "核对所选控制器的采集时间和缺失项  %s\n"
	msgLookupClient  = "诊断终端  %s / AP %s  %s\n"
	msgLookupAPGroup = "对照相同标识的 AP 记录  %s\n"
	msgLookupAP      = "查看 AP   %s / %s  %s\n"
	msgLookupMixed   = "同时匹配终端和 AP，请核对对象后再诊断。\n"
	msgLookupExpand  = "使用 --verbose 展开所有匹配项的详情。\n"
	msgLookupAPs     = "命中 %d 条 AP 记录，请核对控制器和 AP。\n"
)
