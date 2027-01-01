package inspect

import "github.com/gatework/netops/v2/patrol"

const (
	msgHistoricalAP         = "查历史 AP 告警（按当前策略）"
	msgHistoricalDuplicate  = "查历史重复 MAC（按当前策略）"
	msgCompareSaved         = "对照两次已保存的巡检"
	msgVerifyPeer           = "核实同批主备登记"
	msgReviewRule           = "按当前策略复核同批风险"
	msgControllerRecords    = "核对控制器与可用批次"
	msgHistoricalRedundancy = "核对历史清单主备关系"
	msgReadRedundancy       = "复核本批主备关系"
	msgCheckCoverage        = "查看各控制器数据缺口"
)

func redundancyCounts(r Redundancy) []patrol.Count {
	return []patrol.Count{
		{Key: "paired", Title: "主备配对", Value: r.Paired},
		{Key: "role_conflicts", Title: "同角色冲突", Value: r.RoleConflicts},
		{Key: "shared_idle", Title: "共同登记", Value: r.SharedIdle},
		{Key: "master_only", Title: "仅见主", Value: r.MasterOnly},
		{Key: "backup_only", Title: "仅见备", Value: r.BackupOnly},
		{Key: "unknown", Title: "关系待核", Value: r.Unknown},
	}
}

// Count AP registrations, not inferred outages. Keep raw severity and status intact.
func apHistoryCounts(items []patrol.Item) []patrol.Count {
	counts := map[string]int{}
	for _, item := range items {
		if h := item.Assessment; h != nil {
			counts[h.Kind]++
		}
	}
	var out []patrol.Count
	for _, v := range []patrol.Count{
		{Key: "suspected_offline", Title: "疑似离线"},
		{Key: "flapping", Title: "24 小时内反复切换"},
		{Key: "long_idle", Title: "长期未运行"},
		{Key: "shared_registration", Title: "共同登记"},
		{Key: ConfirmationNeedsVerification, Title: "历史证据不足"},
	} {
		if v.Value = counts[v.Key]; v.Value > 0 {
			out = append(out, v)
		}
	}
	return out
}

const (
	msgExpectationMismatch   = "控制器登记关系与冗余预期不符，业务影响待核实"
	msgExpectationUnverified = "主备关系证据不足，无法核实冗余预期"
)
