package cli

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/term"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
)

var collectLabels = map[evidence.Dimension]string{
	wireless.DimensionClients: "终端记录", wireless.DimensionDot1X: "802.1X 会话", wireless.DimensionMAC: "MAC 认证会话",
	wireless.DimensionAccessPoints: "AP", wireless.DimensionBSS: "BSS", wireless.DimensionConflicts: "IP 冲突记录",
	wireless.DimensionBlocked: "黑名单", wireless.DimensionConfiguration: "控制器配置",
}

func (a *app) renderCollection(res workflow.Collected, dims []evidence.Dimension) error {
	if len(dims) == 0 {
		dims = wireless.Dimensions()
	}
	if err := writeCollectSummary(a.env.Stderr, res, dims, a.quiet); err != nil {
		return err
	}
	for _, r := range res.Summary.Devices {
		if r.State != batch.StateSucceeded {
			var codes []string
			for _, code := range r.Codes {
				codes = append(codes, term.Chinese().Text(string(code)))
			}
			fmt.Fprintf(a.env.Stderr, "%s  %s  %s\n", term.SingleLine(r.Device.Label()), statusWords[string(r.State)], strings.Join(codes, "，"))
		}
	}
	if a.verbose {
		fmt.Fprintf(a.env.Stderr, "采集目录：%s\n", term.SingleLine(a.cfg.CollectionDir()))
		return a.renderControllerRows(res, dims)
	}
	_, err := fmt.Fprintln(a.env.Stdout, term.SingleLine(a.cfg.CollectionDir()))
	return err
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

func (a *app) renderControllerRows(res workflow.Collected, dims []evidence.Dimension) error {
	head := []string{"控制器", "状态", "耗时"}
	for _, dim := range dims {
		head = append(head, collectLabels[dim])
	}
	t := newTable(head...)
	for _, r := range res.Summary.Devices {
		row := []string{r.Device.Label(), statusWords[string(r.State)], durationCell(time.Duration(r.DurationMS) * time.Millisecond)}
		for _, dim := range dims {
			v, ok := res.Dimensions[r.Device.ID][dim]
			cell := "—"
			if ok {
				switch {
				case v.Status.Complete():
					cell = strconv.Itoa(v.Facts)
				case v.Status.Usable():
					cell = fmt.Sprintf("%d（部分）", v.Facts)
				default:
					cell = statusWords[string(v.Status)]
				}
			}
			row = append(row, cell)
		}
		t.add(row...)
	}
	return t.render(a.env.Stdout)
}
