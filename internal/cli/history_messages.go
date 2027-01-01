package cli

// History reports distinguish a missing observation from a negative decision.
const (
	historyBatchColumn       = "批次"
	msgAssessmentSummary     = "已保存的巡检共 %d 批，本页 %d 批，按时间从新到旧排列。\n"
	msgAssessmentNone        = "授权范围内没有已保存的巡检结论，缺少基线。\n"
	msgAssessmentOne         = "只有一批巡检，缺少基线。需要两批同范围、同策略的巡检才能复验。\n"
	msgAssessmentHint        = "检查最近两轮能否复验  %s\n"
	msgAssessmentCollect     = "预览巡检范围（含配置，不连接设备）  %s\n"
	msgAssessmentCoverage    = "核对最近的采集失败原因与数据缺口  %s\n"
	msgCompareAuto           = "已选择最近两轮保存的巡检，按对象和策略逐项复验。\n"
	msgCompareRound          = "  巡检批次 %s  有关联观测的控制器 %d / %d 台  观测时间 %s\n"
	msgCompareIDs            = "固定复验或翻页需同时指定 --before 和 --after。首次复验可同时省略这两个参数"
	msgCompareNeedTwo        = "缺少基线。至少需要两轮同范围的已保存巡检，普通采集不会保存巡检结论。\n"
	msgCompareUnlinked       = "缺少基线。本轮没有可关联到观测的通过或异常结论，不能作为独立证据。复验需要两轮有效巡检。\n"
	msgCompareBeforeUnlinked = "前一轮没有可关联到观测的通过或异常结论，无法提供独立证据。请在下一轮有效巡检后复验。\n"
	msgComparePartial        = "两批中有未覆盖所选范围的巡检，暂不自动复验。可缩小范围或手动指定前后批次。\n"
	msgCompareOverlap        = "巡检观测时间重叠或缺少独立证据，暂不自动复验。\n"
	msgSavedScope            = "环境 %s  授权范围内 %d 台控制器  偏移 %d  每页 %d 条\n"
	msgComparisonSummary     = "巡检复验  本页新增 %d  持续 %d  已恢复 %d  不可比较 %d  共 %d 条\n"
	msgCompareScope          = "前批 %s  →  后批 %s  已核验观测 %d 条\n"
	msgCompareCandidate      = "后批仍有风险。可按当前策略复查同一批证据，结果可能与历史策略不同。\n"
	msgCompareNoChanges      = "两批间没有可列出的风险变化。两次均通过的对象不在结果中。\n"
	msgCompareIncomparable   = "请先核对两批的范围、策略与采样时间。缺少可比证据时，不判断恢复。\n"
	msgHistoryUnavailable    = "下一步  核对环境、控制器筛选与批次权限，再重试本次查询。\n"
	msgCompareImpact         = "已恢复仅指后批巡检通过，当前状态仍需核实。\n"
	msgCompareNoBaseline     = "缺少基线，无法判断风险变化。\n"
	msgCompareNoEvidence     = "缺少可比较的巡检结论，无法判断风险变化。\n"
	msgCompareInScope        = "仅比较两批保存的结论。设备键与对象键以缩写显示，完整值见 --json。\n"
	msgSavedGaps             = "证据缺口  %s\n"
	msgSavedEmptyPage        = "本页无记录，原筛选条件下共有 %d 条。\n"
	msgHistoryNext           = "下一步  %s\n"
	msgHistoryMore           = "下一页  %s\n"
	msgCompareNull           = "未观测"
	msgCompareRadio          = "射频 %d"
	msgCompareRuleGap        = "缺少该规则的历史结论"
)

var (
	pairReasons = map[string]string{
		"assessment_pair_page_required": "请从第一页查看最近两轮巡检，再检查能否复验。\n",
		"assessment_pair_required":      msgCompareNeedTwo,
		"after_assessment_unlinked":     msgCompareUnlinked,
		"before_assessment_unlinked":    msgCompareBeforeUnlinked,
		"assessment_scope_incomplete":   msgComparePartial,
		"assessment_time_overlap":       msgCompareOverlap,
	}
	headAssessments = []string{"批次 ID", "涉及的 AC 数", "有关联观测 / 所选 AC", "观测时间", "已关联观测 / 总记录数"}
	headComparison  = []string{"变化", "规则", "设备键", "对象", "前批", "后批", "说明"}
	compareStates   = map[string]string{
		"new": "新增", "persistent": "持续", "resolved": "已恢复", "incomparable": "不可比较",
	}
	compareOutcomes = map[string]string{
		"pass": "通过", "fail": "有风险", "failed": "执行失败", "disabled": "已停用",
		"skipped": "已跳过", "incomplete": "证据不全", "unobserved": "未观测", "ambiguous": "有歧义", "not_assessed": "未评估",
	}
	compareObjects = map[string]string{
		"controller": "控制器", "ap": "AP", "radio": "射频", "client": "终端", "template": "模板",
		"band": "频段", "group": "分组", "policy": "策略", "object": "对象",
	}
	compareReasons = map[string]string{
		"scope_changed": "授权范围内的控制器集合发生变化", "missing_identity": "缺少对象标识", "identity_changed": "对象标识已变化",
		"hardware_changed": "硬件已变化", "hardware_unverified": "无法确认同一硬件", "object_unobserved": "某一批未观测到对象",
		"duplicate_outcome": "同一对象有多条结论", "not_assessed": "缺少有效评估", "policy_changed": "策略已变化",
		"missing_policy": "缺少策略标识", "not_newer": "后批采样时间未推进", "support_not_newer": "佐证时间未推进",
		"evidence_changed": "佐证维度有变化", "evidence_not_advanced": "缺少更新的佐证", "receipt_unverified": "采集回执未核验",
		"before_assessment_unavailable": "缺少基线巡检", "after_assessment_unavailable": "后批巡检不可用",
		"fleet_scope_required": "跨控制器证据不足", "collection_unavailable": "当前授权范围内无法读取所需批次",
		"collection_changed": "读取期间批次发生变化，请重新查询整页",
	}
)

const (
	msgTimelineSummary       = "%s  关联观测 %d  备侧副本 %d  同 AC 漫游 %d  跨 AC 漫游 %d  重关联 %d  缺测 %d\n"
	msgTimelinePeriod        = "%s 至 %s  完整终端采样 %d 次  缺采控制器 %d 台\n"
	msgTimelineNoSamples     = "缺少完整终端采样，无法判断该终端是否接入。\n"
	msgTimelineNoAssociation = "完整终端采样中未见关联，无法据此确认全域离线。\n"
	msgTimelineMissing       = "采样有缺口或关联有歧义，不能跨缺口推断移动。\n"
	msgTimelineAbsence       = "单台控制器未见该终端，无法据此确定断线时间或原因。\n"
	msgTimelineRole          = "同批主备副本只计一次。已核实的同一 AP 主备切换不计为终端漫游。\n"
	msgTimelineNext          = "下一步  按批次核对各控制器的关联和认证时间，用 --json 查看证据摘要。\n"
	msgTimelineWindow        = "下一步  核对所选时段和控制器的历史采集覆盖。\n"
	msgTrendConclusion       = "弱覆盖变化  显示 %d/%d 组，可比 %d 组，其中占比上升 %d 组。\n"
	msgTrendBaseline         = "上期缺少基线，无法比较弱覆盖占比。\n"
	msgTrendNoGroups         = "所选范围内已有采样，但没有可展示的分组。\n"
	msgTrendMissing          = "部分指标缺少证据。已显示的差值只反映两期采样，不能外推到未覆盖的控制器。\n"
	msgTrendNext             = "下一步  对照两期的控制器与采样覆盖，优先复查弱覆盖占比上升的分组。\n"
	msgTrendMeasure          = "下一步  核对两期终端与 AP 的采样记录，必要时调整 --since 以覆盖完整的对照时段。\n"
	msgTrendCoverageGap      = "  缺采控制器 %d 台  跳过 %d 次\n"
	trendPreviousWeak        = "上期弱覆盖"
	trendPreviousGaps        = "上期缺测"
	roamUse                  = "roam [MAC|IP|账号]"
	roamExamples             = "  wireless roam                     # 所选范围的乒乓与粘滞 Top N\n  wireless roam 0200-5e10-0001 --since 2h\n  wireless roam 0200-5e10-0001 --live   # 读取 AC 自身的漫游记录"
	msgRoamStation           = "同 AC 漫游 %d  跨 AC 漫游 %d  重关联 %d\n"
	msgRoamReported          = "证据来源  控制器 %s 上报的历史记录。\n"
	msgRoamLocal             = "证据来源  本地历史采样。\n"
	msgRoamGap               = "轨迹存在缺测，缺口两侧的记录不能拼成一次漫游。\n"
	msgRoamSparse            = "采样不足或关联有歧义，可能漏掉移动事件。\n"
	msgRoamNextEvidence      = "下一步  核对连续采样与关联身份，必要时缩短 watch 采样间隔。\n"
	msgRoamRoles             = "跨 AC 记录需核对 AP 身份。仅控制器主备切换不能证明终端发生漫游。\n"
	msgRoamNoMoves           = "可用样本中未识别出漫游事件，不能排除采样间隔内的移动。\n"
	msgRoamBounceNext        = "下一步  核对往返 AP 的信道与边缘信号，复查覆盖重叠和漫游策略。\n"
	msgRoamNext              = "下一步  按事件时间核对前后 AP、信道和信号变化。\n"
	msgRoamFleetHistory      = "轨迹中有 %d 条存在缺测，%d 条采样不足或有歧义。两类可能重叠。\n"
	msgRoamFleetNext         = "下一步  若仍有漫游报障，按完整 MAC 与报障时段核对单台终端轨迹。\n"
	msgRoamStickyNext        = "下一步  先复核疑似粘滞终端的驻留时间、信号和邻近 AP 覆盖。\n"
	msgRoamCoverage          = "控制器漫游记录  %s  %s  %d 条\n"
	msgRoamEmpty             = "所选窗口内没有匹配的漫游记录，无法证明终端一直未移动。\n"
	msgRoamNoProof           = "漫游记录不完整，无法据此排除移动。\n"
	msgRoamCheck             = "下一步  核对控制器历史记录的时间范围和采集完整性。\n"
)

var historyReasons = map[string]string{
	"incomplete_controller_sweep":  "本轮 AC 采样不全，无法推断移动或掉线",
	"ap_hardware_changed":          "同名 AP 硬件标识变化，关联连续性待核",
	"possible_controller_takeover": "可能发生控制器接管，未计为跨 AC 漫游",
	"sampling_window_exceeded":     "超出漫游连续性窗口，需核对更密集的观测",
	"incomplete_decode":            "解析不完整", "ambiguous_ap": "AP 身份有歧义", "ambiguous_radio": "射频标识有歧义",
	"complete": "完整", "unavailable": "不可用", "time_unknown": "记录时间不明", "missing": "缺少记录", "out_of_scope": "超出授权范围",
}
