package cli

const (
	authColumn         = "关联核对"
	accessMultiple     = "多个 MAC"
	accessSingle       = "单 MAC"
	accessNone         = "未见占用"
	accessUnknown      = "待核实"
	accessConflicts    = "冲突历史  %d 个控制器与地址组合，关联表中多 MAC 占用 %d，未见多占 %d，待核实 %d。\n"
	accessConflictHint = "按同一 AC 的关联表采样核对。地址缺测时无法排除其他占用。历史记录不能证明仍在冲突，多 MAC 还需核对 VLAN 与租约。\n"
	authMatched        = "匹配"
	authConflict       = "关联矛盾或歧义"
	authMismatch       = "VLAN 不一致"
	authSummary        = "认证会话 %d  唯一关联 %d（其中授权 VLAN 差异 %d）  矛盾或歧义 %d  待核实 %d\n"
	authUnknownHint    = "认证方式未知、未匹配或采样时间不一致均不能证明认证失败。可用 client 配合 --symptom connect 核对。\n"
)
