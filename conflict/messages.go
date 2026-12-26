package conflict

// Operator-facing words. All Chinese text of this package lives here.

var patternWords = map[Pattern]string{
	PatternShared:   "多 MAC 抢同一 IP",
	PatternPair:     "两 MAC 反复互抢",
	PatternSporadic: "偶发",
}

var patternAdvice = map[Pattern]string{
	PatternShared:   "先核对静态地址分配、DHCP 租约及 DHCP Snooping 记录，确认是否有未授权的 DHCP 服务器",
	PatternPair:     "请核实两个地址是否来自同一设备的不同网卡，或终端是否启用了随机 MAC 并切换了地址",
	PatternSporadic: "核对冲突双方、发生时间与租约记录，留意是否重复出现",
}
