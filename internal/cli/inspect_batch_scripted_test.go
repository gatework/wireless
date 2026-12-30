//go:build scripted

package cli_test

import (
	"strings"
	"testing"

	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/cli"
)

func TestInspectBatchLists(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	saved := l.run(cli.ExitOK, [][]step{fullSweep(t)}, "health", "--collect", "--all")
	id := decode[health.Report](t, saved).Result.CollectionID
	for _, tc := range []struct{ cmd, want string }{
		{"ap list", "AP 编号"},
		{"ap list --ap-id 3 --inventory-only", "AP 编号"},
		{"ap peers --ap 3", "AP 隧道关系"},
		{"risk summary", "风险"},
		{"radio list", "利用率"},
		{"bss list", "BSSID"},
		{"client list", "192.0.2."},
		{"client associations --target 192.0.2.10", "192.0.2.10"},
		{"auth sessions", "关联核对"},
		{"risk list", "当前策略"},
		{"controller get", "控制器详情"},
		{"ap get 3", "查看关联终端"},
		{"ap check", "AP 配置与运行对账"},
		{"config aps", "AP 配置声明"},
		{"config services", "无线服务模板"},
		{"radio check --ap 3", "射频配置与实测对账"},
		{"service check 0200-5e20-0011", "无线服务与广播对账"},
		{"client diagnose 192.0.2.10", "终端诊断"},
		{"client associations 192.0.2.10", "继续诊断"},
		{"auth sessions 0200-5e10-0001", "认证会话"},
	} {
		args := append([]string{"inspect"}, strings.Fields(tc.cmd)...)
		args = append(args, "--limit", "1", "--settings", l.settings)
		code, text, diag := labRun(t, l.home, args...)
		if code > cli.ExitIncomplete || strings.HasPrefix(text, "{") || !strings.Contains(text, tc.want) || !strings.Contains(text, "自动选用") || !strings.Contains(text, id) {
			t.Errorf("%q: exit=%d stdout=%s stderr=%s", tc.cmd, code, text, diag)
		}
		if strings.Contains(text, "下一页") && (!strings.Contains(text, "--collection-id "+id) || !strings.Contains(text, "--settings") || !strings.Contains(text, "--limit 1")) {
			t.Errorf("lost scope on next page: %s", text)
		}
	}
}
