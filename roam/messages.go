package roam

// Operator-facing words. All Chinese text of this package lives here.

var confidenceWords = [...]string{ConfidenceNone: "", ConfidenceLow: "低", ConfidenceMedium: "中", ConfidenceHigh: "高"}

var reasonWords = map[Reason]string{
	ReasonWeakAndStaying: "信号弱仍长时间停留在当前 AP",
	ReasonNoBTM:          "终端不支持 802.11v BTM，AC 无法引导其漫游",
	ReasonLongDwell:      "弱信号下已停留 30 分钟以上",
	ReasonVeryWeak:       "信号远低于阈值",
	ReasonBetterAPSeen:   "轨迹显示终端曾在其他 AP 上以明显更好的信号关联",
	ReasonSSIDNoBTM:      "加重因素：该 SSID 未开启 bss transition-management",
	ReasonNoAntiSticky:   "加重因素：所在射频未开启 sacp anti-sticky",
	ReasonNoAlternative:  "附近没有其他在线 AP，属覆盖不足而非粘滞",
}

var policyWords = map[PolicyCode]string{
	PolicyStickyLoop:    "anti-sticky 阈值高于接入拒绝阈值，区间内的终端可能反复断开和重连，请核对关联事件",
	PolicyPower24Above5: "2.4 GHz 功率上限高于 5 GHz，请结合实测发射功率和终端选频核实影响",
	PolicyWide24:        "2.4 GHz 配置或观测到 40 MHz 频宽，请结合邻居信道与实测占用核实干扰",
}
