package cli

import (
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
)

// Operator-facing text. All Chinese output of the command line lives here.

const (
	flagCollectPreview = "预览本地控制器、采集维度、并发与复用时限，不连接设备"
	msgPreviewPending  = "本地预览未读取 Netdisco，实际采集范围尚未确定。\n"
	flagCollectOutput  = "导出本次采集快照的根目录"
	msgCollectPath     = "快照目录 %s\n"
	shortRoot          = "多控制器无线运维：终端定位、入网诊断、信号分析、巡检与处置"
	longRoot           = `按 IP、MAC、账号或 AP 名查询 H3C 无线控制器上的终端位置、认证会话和射频质量。
终端查询默认读取本地证据。需要当前数据时，添加 --live 刷新本次查询，或先运行 wireless collect --select id=ac1。
cache import 返回快照 ID。用 snapshot show ID 查看清单，用 --snapshot ID 回放同一批运行回显。
变更通过 change --plan 生成计划，用 change --show 查看命令和回读，再用 change --apply 执行。`
	rootExamples = `  wireless summary --environment lab
  wireless health --environment lab
  wireless health --focus ap --detail --environment lab
  wireless client 192.0.2.10 --symptom slow --environment lab
  wireless inspect assessment list --environment lab
  wireless find alice --environment lab
  wireless find alice --environment lab --live
  wireless cache import ./captures --environment lab
  wireless snapshot list --environment lab
  wireless snapshot show ID --environment lab
  wireless summary --environment lab --snapshot ID
  wireless change --plan --action kick 192.0.2.10 --environment lab`

	shortCollect      = "采集所选控制器的运行回显并更新缓存"
	shortFind         = "跨控制器定位终端/AP（IP、网段、MAC、MAC 片段、账号、AP 名）"
	shortClient       = "终端全景：位置、入网链路、信号与分层诊断"
	shortAP           = "AP 列表或详情：状态、射频、BSS 与终端"
	shortAuth         = "认证会话查询与统计（802.1X / MAC）"
	shortConflicts    = "IP 冲突历史（按 IP 聚合）"
	shortSummary      = "值班概览，查看在线 AP、终端关联、主备归并与 SSID 分布"
	shortHealth       = "值班巡检，区分处置优先级、待核实项与证据缺口"
	shortKick         = "为终端所在的控制器生成踢下线计划"
	shortRF           = "射频体检：信道规划、忙碌/噪声射频、AP 终端质量与漫游策略问题"
	shortRoam         = "漫游分析：全网乒乓与粘滞，或单终端漫游时间线"
	shortWatch        = "周期采集终端列表，保持缓存常热并积累漫游轨迹"
	shortStatus       = "运行状态：配置、凭据、缓存各维度数据时间、刷新失败与轨迹"
	shortCacheRefresh = "强制刷新选定控制器及维度，返回不可变采集批次"
	shortCachePrune   = "清理中断写入留下的临时目录"
	shortBlock        = "查看静态黑名单"
	shortBlockAdd     = "为所选控制器生成静态黑名单添加计划"
	shortBlockDel     = "为所选控制器生成静态黑名单移除计划"
	shortBlockList    = "从已保存的配置查看静态黑名单，--live 向控制器实时核对"

	flagConfig     = "工具运行设置 YAML 文件（可用 $WIRELESS_CONFIG 指定）"
	flagEnvFile    = "联机凭据文件（0600），默认使用环境配置指定的文件"
	flagSnapshot   = "回放所选环境的运行快照 ID，可用 snapshot list 查看"
	flagJSON       = "以 JSON 输出"
	flagLive       = "忽略缓存有效期，实时刷新所需数据"
	flagVerbose    = "终端诊断显示正常项，射频巡查展开信道分布和功率，inspect 列表显示完整键"
	flagOffline    = "只用本地缓存，绝不连接设备"
	flagCache      = "旧版目录选项，使用 netops settings paths --module wireless 查看缓存和轨迹"
	flagController = "选择控制器，可重复，如 id=ac1、site=hq 或 192.0.2.0/24"
	flagDimension  = "只采集指定维度，可重复：clients dot1x_sessions mac_sessions access_points bss ip_conflicts blocked_macs configuration"
	flagParallel   = "并发控制器数（默认取配置 parallel）"
	flagMethod     = "认证方式：dot1x 或 mac"
	flagUser       = "按账号片段筛选认证会话，忽略大小写"
	flagSSID       = "SSID（精确匹配）"
	flagVLAN       = "按授权 VLAN 筛选认证会话，如 3100-3199,3267"
	flagIP         = "IP 或网段"
	flagDays       = "只看最近 N 天（0 表示全部）"
	flagSave       = "将执行成功后保存配置的步骤纳入计划"
	flagWeak       = "仅列出有弱信号终端的 AP，详情仅列出正值 RSSI 低于该值的终端，0 表示全部"
	flagLimit      = "文本列表最多显示的条数，0 表示全部；ap 列表显式指定时也限制 JSON 结果"
	flagSince      = "本地漫游采样的回看时长，如 1h、24h"
	flagInterval   = "采样间隔，最短 30s。优先取 watch.interval，否则按所选维度中最短的默认周期"
	flagBand       = "按 2.4g、5g 或 6g 筛选信道规划"
	flagFile       = "批量目标文件：每行一个 MAC、IP 或账号，# 开头为注释"
	flagAll        = "将同一输入命中的所有终端 MAC 纳入计划"
	flagTop        = "每项排名最多列出 N 条，显式指定时也限制 JSON 结果"
	flagRounds     = "采集轮数，文本模式 0 表示直到 Ctrl-C，JSON 模式须指定正数"

	flagAllControllers     = "选择所有授权控制器，可结合 --exclude 排除；不可与 --select 同用"
	msgAmbiguousCollection = "--all 与 --select 不可同时使用。cache refresh 默认强刷，请保留 --select 并移除旧的 --all"
	msgChooseControllers   = "请用 --select 选择控制器，或用 --all 明确选择所有授权控制器"
	msgSnapshotCollection  = "采集与 --snapshot 不可同用"
	msgCollectionPlan      = "采集维度 %s，并发 %d，复用时限 %s\n"
	msgRetryBatch          = "配置补采批次 %s（%d 台）\n"
	msgPublishedBatch      = "采集批次 %s\n"
)

// Table headers.
var (
	headFindClients    = []string{"控制器", "AP", "射频/信道", "SSID", "VLAN", "IPv4", "MAC", "账号", "入网", "RSSI", "在线"}
	headSessions       = []string{"控制器", "类型", "MAC", "账号", "域", "方式", "IPv4", "AP", "SSID", "授权VLAN", "在线"}
	headAPs            = []string{"控制器", "AP", "状态", "隧道角色", "型号", "IP", "MAC", "终端", "在线", "版本"}
	headConflicts      = []string{"控制器", "IP", "次数", "最近", "涉及 MAC"}
	headConflictGroups = []string{"控制器", "IP", "次数", "最近", "模式", "同 AC 占用", "MAC", "判断"}
	headBlocked        = []string{"控制器", "MAC", "来源", "说明"}
	headRadios         = []string{"射频", "状态", "类型", "信道", "带宽", "功率", "利用率", "噪声", "BSSID"}
	headBSS            = []string{"射频", "BSSID", "SSID", "模板", "VLAN", "AKM", "用户认证"}
	headAPClients      = []string{"MAC", "IPv4", "账号", "SSID", "射频", "RSSI", "速率 Rx/Tx", "入网", "在线"}
	headSummary        = []string{"控制器", "版本", "AP 在线/总", "License 余/总", "终端", "802.1X", "MAC", "冲突(7天)", "完整性"}
	headSSID           = []string{"SSID", "终端", "2.4G", "5G", "6G", "入网方式", "RSSI 样本", "平均RSSI", "弱信号"}
	headCollect        = []string{"控制器", "状态", "耗时", "维度", "错误"}
	headStats          = []string{"维度", "取值", "会话数"}
	headChannelDetail  = []string{"信道:数量", "功率"}
	headChannels       = []string{"控制器", "AP 组", "频段", "射频", "最多同频", "忙碌/有效", "噪声高/有效"}
	headAPQuality      = []string{"控制器", "AP", "终端", "2.4G/5G/6G", "均分", "P10", "中差", "主因"}
	headPolicy         = []string{"控制器", "AP", "射频", "问题"}
	headPingPong       = []string{"MAC", "控制器", "往返 AP", "次数", "最快", "同频", "边界信号"}
	headSticky         = []string{"MAC", "控制器", "AP", "RSSI", "置信度", "依据"}
	headTimeline       = []string{"时间", "事件", "从", "到", "信道", "RSSI"}
	headPlan           = []string{"控制器", "MAC", "动作", "命令", "回读"}
	headBlacklist      = []string{"MAC", "范围", "控制器"}
)

// Messages.
const (
	msgNotFound          = "未找到匹配 %q 的记录\n"
	msgNoCache           = "查询范围内没有运行回显（本地目录 %s）。可用 wireless cache import DIR --environment NAME 导入，或运行 wireless collect --select id=ac1 采集。\n"
	msgNoMatch           = "--select %s 没有匹配的控制器。可选控制器为 %s\n"
	msgImported          = "已从 %[2]s 导入 %[1]d 台控制器的数据到本地缓存 %[3]s\n"
	msgTargetsFailed     = "读取控制器清单失败，本次只用缓存：%v\n"
	msgRefreshing        = "刷新 %s …\n"
	msgHiddenOK          = "  （另有 %d 项正常，--verbose 显示）\n"
	msgConflictPattern   = "  %s：%d 个 IP —— %s\n"
	noteForeign          = "未出现在本次完整终端表的常用网段中"
	noteBatch            = "%[2]d 个 MAC 同属 OUI %[1]s（同批设备）"
	msgTruncated         = "（显示前 %d 条，共 %d 条；--limit 0 显示全部）\n"
	msgImportResult      = "读取 %d 台控制器，更新 %d 台，缓存目录 %s\n"
	msgPruned            = "已清理 %d 个临时目录\n"
	msgSectionClients    = "终端（%d）\n"
	msgSectionOrphans    = "仅有认证会话、当前未关联的终端（%d）\n"
	msgSectionAPs        = "AP（%d）\n"
	msgSectionConfl      = "IP 冲突（%d 个 IP）\n"
	msgSectionBlocked    = "黑名单（%d）\n"
	msgClientTitle       = "== 终端 %s @ %s ==\n"
	msgLocation          = "位置    AP %s（%s %s）Radio %d  %s 信道 %d %s  BSSID %s\n"
	msgNetwork           = "网络    SSID %s  VLAN %s  IPv4 %s  IPv6 %s  账号 %s\n"
	msgAccess            = "入网    %s"
	msgSession           = "认证    %s 会话：账号 %s  域 %s  方式 %s  初始VLAN %s → 授权VLAN %s  上线 %s（%s）\n"
	msgChain             = "链路    模板 %s  域 %s  方案 %s  服务器 %s%s\n"
	msgPortal            = "  Portal %s"
	msgLink              = "信号    RSSI %s%s  噪声 %s  信道利用率 %s  模式 %s %s  速率 Rx/Tx %.1f/%.1f Mbps  吞吐 %.1f/%.1f Kbps\n"
	msgDBm               = " ≈ %d dBm"
	msgOnline            = "在线    %s  漫游 %s  休眠计数 %d\n"
	msgDiagnosis         = "诊断（%s）\n"
	msgPlanTitle         = "执行计划（%d 条）\n"
	msgResolveNone       = "%q 没有对应的终端%s\n"
	msgResolveMany       = "%q 对应 %d 个 MAC：%s；确认全部处理请加 --all，或改用完整 MAC\n"
	msgConflictHint      = "（IP 冲突记录中出现过：%s，未自动纳入）"
	msgNotOnline         = "%s 当前没有在线关联记录，跳过踢下线。可用 wireless change --plan --action block 规划封堵。\n"
	msgBlacklist         = "静态黑名单：%d 个 MAC，已取得 %d/%d 台控制器的完整回执\n"
	msgConsistent        = "全网一致"
	msgPartialBlock      = "已列入 %d 台，确认缺失 %d 台，未知 %d 台"
	msgListFailed        = "读取 %s 失败：%v\n"
	msgLookupHint        = "可输入：IP、网段（192.0.2.0/24）、完整或部分 MAC（d5c7、aa32*、*d5c7，任意分隔符/全角均可）、账号、AP 名\n"
	msgRFTotals          = "射频巡查  繁忙 %s（≥%d%%）  高噪声 %s（>%d dBm）  有信道记录 %d\n"
	msgRFLoad            = "全频段入榜 AP %d  中差质量 %s  策略问题 %d 条\n"
	msgRFCheck           = "最先核对  %s  AP %s，P10 %d，中差 %d/%d。%s\n"
	msgRFUnknown         = "另有 %d 条信道记录缺少明确的运行状态，未计入信道规划。\n"
	msgRFClock           = "观测时间未知或相隔超过 30 分钟，已跳过 %d 台 AC 的终端质量排名和 %d 台 AC 的射频策略比对。\n"
	msgRFHint            = "样本分母只含有效测量。横线表示缺测，排名不覆盖样本不足的 AP。\n"
	msgRFChannels        = "信道规划（同频数量不代表干扰，--verbose 查看分布和功率）\n"
	msgRFQuality         = "\n全频段 AP 质量（按 P10 升序，至少 3 个有效样本，前 %d）\n"
	msgRFPolicy          = "\n射频策略问题（%d）\n"
	msgRoamPingPong      = "乒乓漫游：%d / %d 个终端（近 %s）\n"
	msgRoamSticky        = "疑似粘滞终端（%d）\n"
	msgNoTrack           = "当前数据中没有 %q 的漫游轨迹。可回放含该终端漫游记录的快照，或用实时查询读取控制器记录。\n"
	msgTrackTitle        = "== %s：%d 次采样，跨度 %s，事件 %d ==\n"
	msgTrackPingPong     = "乒乓漫游：%s 往返 %d 次，最快 %s\n"
	msgWatchRun          = "watch %s 第 %d 轮 %s，%s，耗时 %s\n"
	msgHistoryFailed     = "watch %s 作业历史写入失败，请检查存储及权限。\n"
	msgEventUndelivered  = "事件未送达：%v\n"
	msgCollectionStorage = "采集存储或临时文件清理失败，请检查空间、权限及本次采集 ID。\n"
	msgNoHistory         = "本次没有本地漫游采样，已跳过乒乓漫游检查。wireless watch 可为后续缓存查询积累轨迹。\n\n"
	msgFactors           = "评分    %s\n"
	msgFinding           = "  [%s] %-4s %s\n"
	msgAPTitle           = "== AP %s @ %s ==\n"
	msgAPInfo            = "状态 %s  隧道角色 %s  型号 %s  序列号 %s  IP %s  MAC %s  组 %s\n版本 %s  在线 %s  系统运行 %s  重启原因 %s  供电 %s  Echo 丢失 %s\n"
	msgAPConflict        = "AP 或射频标识冲突，无法确认 BSS 与终端归属。\n"
	msgAPClientsTitle    = "终端（%d，按 RSSI 升序）\n"
	msgStatsTitle        = "统计\n"
	msgSummaryFleet      = "范围  已观测 %d/%d 台 AC  %d 个 SSID\n"
	msgSummaryAP         = "归并后 AP %d  运行 %d  Idle %d  状态未知 %d  已知状态在线率 %s\n"
	msgSummaryMAC        = "终端关联 %d  不同 MAC %d  多关联 MAC %d  无有效 MAC %d\n"
	msgTunnels           = "控制器上报  AP 原始 %d  运行 %d  终端原始 %d\n已合并  备隧道 %d  空闲注册 %d  终端副本 %d  未配对备隧道 %d\n"
	msgCountingHint      = "已保留未核实的关联，MAC 数不能直接代表人数。\n"
	msgControllerRows    = "\n各控制器原始口径，缺证时计数只涵盖已取得的记录\n"
	msgSSIDTitle         = "\nSSID 分布\n"
)

// outcomeWords name execution results.
var outcomeWords = map[string]string{
	"configuration_verified": "已生效并回读确认", "failed": "失败（未下发或前置条件不满足）",
	"uncertain": "不确定（可能已下发，请人工核对）", "executing": "执行中断", "confirmed": "未开始",
}

// kindWords name the object kinds of health subjects.
var kindWords = map[string]string{
	"ap": "AP", "radio": "射频", "client": "终端", "template": "模板", "group": "AP组", "band": "频段",
	"ip": "IP", "policy": "策略",
}

// policyShort names radio policy problems in summaries.
var policyShort = map[string]string{
	"anti_sticky_above_reject": "anti-sticky 高于接入拒绝阈值", "power_24_above_5": "2.4G 功率高于 5G", "wide_24": "2.4G 40MHz",
}

// statsWords name authentication statistics dimensions.
var statsWords = map[string]string{"type": "类型", "ssid": "SSID", "domain": "认证域", "vlan": "授权 VLAN"}

// wordYes marks a true flag in tables.
const wordYes = "是"

// eventWords name roaming events.
var eventWords = map[roam.EventKind]string{
	roam.EventRoam: "漫游", roam.EventInterAC: "跨 AC 漫游", roam.EventReassoc: "重关联",
}

// levelWords are the bracketed level labels of diagnosis findings.
var levelWords = map[string]string{"ok": "正常", "info": "提示", "warn": "警告", "fail": "故障"}

// layerWords name diagnosis layers.
var layerWords = map[string]string{
	"association": "关联", "radio": "射频", "auth": "认证", "address": "地址", "control": "管控", "ap": "AP",
}

// severityWords name health severities.
var severityWords = map[string]string{"info": "提示", "low": "低", "medium": "中", "high": "高", "critical": "严重"}

// statusWords name evidence statuses.
var statusWords = map[string]string{
	"complete": "完整", "partial": "部分", "failed": "失败", "unsupported": "不支持", "not_requested": "未采集",
	"succeeded": "成功", "skipped": "未执行", "cancelled": "已取消",
}

// defaultLimit is how many rows a list shows unless --limit says otherwise.
const defaultLimit = 50

// Verdict fragments.
const (
	verdictQuality   = "质量 %s(%d)"
	verdictUnscored  = "质量 未知（无信号数据）"
	verdictSticky    = "疑似粘滞(%s)"
	verdictPingPong  = "乒乓漫游"
	verdictSeparator = "｜"
)

// factorWords name quality factors.
var factorWords = map[quality.Factor]string{
	quality.FactorSignal: "信号", quality.FactorEfficiency: "速率", quality.FactorAirtime: "空口",
	quality.FactorNoise: "噪声", quality.FactorLoad: "负载",
}

// Freshness banner.
const (
	bannerHead          = "数据：%d 台 AC，最旧 %s"
	bannerStale         = "，%d 台已过有效期"
	bannerSep           = "｜"
	bannerFailed        = "%s 刷新失败（%s），使用 %s 的缓存"
	bannerNotConfigured = "%s 未在配置中，无法刷新"
	bannerOffline       = "离线模式"
	bannerNoLogin       = "未配置设备凭据，仅用缓存"
	bannerLive          = "已实时刷新"
	ageUnknown          = "未知"
	ageJustNow          = "刚刚"
	ageMinutes          = "%d 分钟前"
	ageHours            = "%d 小时前"
	ageDays             = "%d 天前"
)

// Help groups and status labels.
const (
	titleFind         = "定位查询："
	titleAnalyze      = "诊断分析："
	titleCache        = "采集与缓存："
	titleAction       = "处置："
	statusController  = "控制器"
	statusClients     = "终端"
	statusSessions    = "认证会话"
	statusAPs         = "AP/BSS"
	statusConflicts   = "冲突/黑名单"
	statusConfig      = "配置"
	statusLastRefresh = "最近刷新"
	statusStaleMark   = "*"
	statusConfigLine  = "配置文件  %s\n"
	statusNoConfig    = "未找到（使用默认值；示例见 examples/wireless.yml）"
	statusLoginLine   = "设备凭据  %s，可刷新控制器 %d 台\n"
	statusCacheLine   = "本地缓存  %s（模式 %s，单次刷新预算 %s，失败后 %s 内不重试）\n"
	statusSourceLine  = "离线来源  %s（固定历史快照）\n"
	statusJournalLine = "漫游轨迹  %s 至 %s（%d 天）\n"
	statusWatchLine   = "watch %-8s 上次运行 %s，%s %s\n"
	statusNoJournal   = "漫游轨迹  当前数据来源无本地采样记录\n"
	wordConfigured    = "已配置"
	wordMissing       = "未配置"
)

// Error wording.
const (
	errPrefix       = "错误："
	errEmptyQuery   = "错误：查询内容为空，请输入 IP、MAC、账号或 AP 名"
	errInvalidIP    = "--ip 需要有效的 IP 地址或网段"
	errInvalidMAC   = "错误：无法识别的 MAC 地址；支持 aabb-ccdd-eeff、aa:bb:cc:dd:ee:ff、aabb.ccdd.eeff 等写法"
	errNoLogin      = "错误：未配置设备凭据：设置 NC_H3C_WIRELESS_USERNAME/PASSWORD（或 NC_DEVICE_*），可写在配置同目录的 0600 .env 中"
	errConfigPrefix = "配置错误："
	errUsagePrefix  = "参数错误："
	errUsageHint    = "（加 --help 查看用法）"
)

// panelWidth is the width long finding lines wrap at.
const panelWidth = 110

const (
	shortTrend       = "只读分析历史采集，比较容量与终端体验"
	exampleTrend     = "  wireless trend --group-by site --since 24h\n  wireless trend --group-by ssid --top 10 --json"
	errTrendGroup    = "--group-by 仅支持 site、ssid 或 ap"
	errTrendSource   = "趋势分析仅读取采集历史，不能使用 --live 或 --snapshot"
	flagTrendGroup   = "分组维度（site、ssid、ap）"
	flagTrendSince   = "当前窗口时长，基线为此前等长窗口"
	flagTrendTop     = "最多显示的分组数（0 为全部）"
	trendCurrent     = "本期"
	trendPrevious    = "上期"
	trendUnknown     = "未标注"
	msgTrendCoverage = "%s %s 至 %s  %d 批次 %d 台 AC  终端采样 %d 次  AP 采样 %d 次  %s\n"
	msgTrendEmpty    = "所选范围无可用历史。趋势仅使用已保存的 collect 或 watch 批次。\n"
	msgTrendFoot     = "显示 %d/%d 组。弱覆盖变化单位为百分点，漫游率按每百终端小时计算。- 表示缺少可比证据。\n"
)

var headTrend = []string{"分组", "峰值", "P95", "弱覆盖", "弱覆盖变化", "质量P10", "忙碌", "拥塞", "漫游率", "本期缺测"}
var trendWords = map[string]string{
	"client_time_regression":    "同一控制器的终端采样时间逆序，停止跨段推断",
	"observation_time_mismatch": "AP 与终端采样相差超过 30 分钟",
	"no_client_samples":         "缺终端采样", "no_ap_samples": "缺 AP 采样", "no_samples": "无采样", "no_rssi": "缺 RSSI",
	"no_radio_measurements": "缺射频测量", "no_paired_load": "缺同期负载", "insufficient_track": "轨迹不足",
	"missing_controller": "部分 AC 未采到", "collection_failed": "采集失败", "incomplete_dimension": "维度不完整",
	"missing_command": "回显缺失", "incomplete_aps": "AP 表不完整", "incomplete_clients": "终端表不完整", "ambiguous_station": "多处关联",
}

const (
	shortTimeline        = "回看单个 MAC 的关联、认证、漫游和地址冲突记录"
	exampleTimeline      = "  wireless timeline 0200-5e10-0001 --since 24h --json\n  wireless timeline 0200-5e10-0001 --since 30m --include-absent"
	flagTimelineSince    = "从现在向前回看的时长，如 1h、24h"
	flagTimelineAbsent   = "列出各 AC 完整关联表未见该 MAC 的采样，单台未见不能证明全域掉线"
	msgTimelineReplica   = "同批备侧关联副本，不计入漫游"
	msgTimelineAbsent    = "仅此 AC 的完整关联表未见，请核对同批其他 AC"
	errTimelineSource    = "终端时间线仅读取采集历史，不能使用 --live 或 --snapshot"
	msgTimelineEmpty     = "所选时段与控制器中没有该 MAC 的观测记录。\n"
	msgTimelineAmbiguous = "关联证据冲突，无法判定漫游"
)

var headStationTimeline = []string{"采样时间", "AC", "事件", "数据表", "AP", "SSID", "地址", "IPv6", "VLAN", "授权 VLAN", "说明"}
var timelineWords = map[string]string{
	"association": "关联", "absent": "未见关联", "authentication": "认证", "ip_conflict": "地址冲突", "gap": "缺测",
	"roam": "漫游", "inter_ac_roam": "跨 AC 漫游", "reassoc": "重新关联",
}

const headImpact = "采样状态与预计影响（执行前复核）"

var impactWords = map[string]string{
	"associated": "已关联", "not_seen": "未见关联", "unknown": "关联未知",
	"recheck": "待回读", "disconnect": "断开连接", "already_satisfied": "已满足",
	"add_static_entry": "加入静态黑名单", "remove_static_entry": "移出静态黑名单",
}

const shortInspect = "离线查询授权范围内的固定批次、终端诊断与风险复验"
const inspectExamples = "  wireless inspect ap list\n  wireless inspect controller list --environment lab\n  wireless inspect client diagnose --collection-id ID --target 192.0.2.10 --json\n  wireless inspect risk compare --before W1 --after W2 --json"

var inspectGroups = map[string]string{"collection": "查找可用采集批次", "config": "配置发现", "service": "服务模板与广播核对", "controller": "控制器与观测批次", "ap": "无线接入点", "radio": "射频指标", "bss": "无线服务", "client": "终端与接入诊断", "auth": "认证会话", "assessment": "已保存的巡检", "risk": "风险明细与复验"}
