package cli

import (
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

const (
	statusMissing   = "缺证"
	statusWarnings  = "解析提示 %d"
	statusIdentity  = "标识不唯一"
	statusFallback  = "回退至旧观测"
	statusAttempt   = "最近尝试%s"
	statusClock     = "时间待核实"
	statusExpired   = "已过期"
	statusGapLine   = "\n证据待核实  %d 项，其中仅过期 %d 项。表内时间为原始观测时间。\n"
	statusFixedHint = "固定快照无法补采，请核对原始批次。\n"
	statusPreview   = "首项补采预览（不会连接控制器）  %s\n"
)

var (
	headDimensionGaps = []string{"控制器", "维度", "观测 UTC", "原因", "影响判断"}
	dimensionImpact   = map[evidence.Dimension]string{
		wireless.DimensionAccessPoints:  "AP 与射频",
		wireless.DimensionClients:       "终端关联",
		wireless.DimensionBSS:           "服务绑定",
		wireless.DimensionDot1X:         "802.1X 授权",
		wireless.DimensionMAC:           "MAC 授权",
		wireless.DimensionConflicts:     "地址冲突",
		wireless.DimensionBlocked:       "黑名单",
		wireless.DimensionConfiguration: "接入与策略",
	}
)
