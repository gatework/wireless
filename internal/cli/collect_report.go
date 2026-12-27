package cli

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
)

var collectLabels = map[evidence.Dimension]string{
	wireless.DimensionClients: "终端记录", wireless.DimensionDot1X: "802.1X 会话", wireless.DimensionMAC: "MAC 认证会话",
	wireless.DimensionAccessPoints: "AP", wireless.DimensionBSS: "BSS", wireless.DimensionConflicts: "IP 冲突记录",
	wireless.DimensionBlocked: "黑名单", wireless.DimensionConfiguration: "控制器配置",
}

func writeCollectSummary(out io.Writer, res workflow.Collected, dims []evidence.Dimension, quiet bool) error {
	groups := [][]evidence.Dimension{
		{wireless.DimensionClients, wireless.DimensionAccessPoints, wireless.DimensionBSS},
		{wireless.DimensionDot1X, wireless.DimensionMAC},
		{wireless.DimensionConflicts, wireless.DimensionBlocked, wireless.DimensionConfiguration},
	}
	var missing []string
	reused := 0
	for _, r := range res.Receipts {
		if r.Source == cache.SourceReused && r.Failure == "" {
			reused++
		}
	}
	var lines []string
	for _, group := range groups {
		var cells []string
		for _, dim := range group {
			if !slices.Contains(dims, dim) {
				continue
			}
			cell, complete := dimensionTotal(res, dim)
			cells = append(cells, collectLabels[dim]+" "+cell)
			if complete != res.Summary.Requested {
				missing = append(missing, fmt.Sprintf("%s %d/%d 台完整", collectLabels[dim], complete, res.Summary.Requested))
			}
		}
		if len(cells) > 0 {
			lines = append(lines, strings.Join(cells, "，"))
		}
	}
	if quiet {
		if len(missing) == 0 {
			return nil
		}
		_, err := fmt.Fprintln(out, "数据不完整："+strings.Join(missing, "；"))
		return err
	}
	coverage := fmt.Sprintf("%d 台控制器的 %d 项数据均已采集完整。", res.Summary.Requested, len(dims))
	if reused > 0 {
		coverage += fmt.Sprintf("其中 %d 台复用了时限内的观测。", reused)
	}
	if len(missing) > 0 {
		coverage = "数据不完整：" + strings.Join(missing, "；") + "。以下为已取得的记录数。"
	}
	_, err := fmt.Fprintln(out, coverage+"\n"+strings.Join(lines, "\n"))
	return err
}

func dimensionTotal(res workflow.Collected, dim evidence.Dimension) (string, int) {
	total, usable, complete := 0, 0, 0
	for _, ds := range res.Dimensions {
		v := ds[dim]
		if v.Status.Usable() {
			total += v.Facts
			usable++
		}
		if v.Status.Complete() {
			complete++
		}
	}
	if usable == 0 {
		return "未知", complete
	}
	return strconv.Itoa(total), complete
}
