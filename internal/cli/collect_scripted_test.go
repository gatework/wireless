//go:build scripted

package cli_test

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gatework/net-connector/transport"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/cli"
)

// Refuse before login. Capture the actual budget at the transport boundary.
type collectionTransport struct {
	seen atomic.Pointer[budget.Budget]
	code failure.Code
}

func (d *collectionTransport) Dial(ctx context.Context, _ transport.Target, _ transport.Auth, _ transport.Window) (transport.Connection, error) {
	d.seen.Store(budget.FromContext(ctx))
	return transport.Connection{}, failure.New(d.code, "fixture")
}

func TestUnreachablePatrolNeedsTwoNewObservations(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	var out, diag bytes.Buffer
	d := collectionTransport{code: failure.CodeUnreachable}
	exit := cli.Run(t.Context(), []string{"health", "--collect", "--all", "--settings", l.settings}, cli.Env{
		Home: l.home, Stdout: &out, Stderr: &diag,
		Configure: func(o *bootstrap.Options) { o.Transport, o.DisableRecording = &d, true },
	})
	if exit != cli.ExitIncomplete || d.seen.Load() == nil || !strings.Contains(out.String(), "不能用作复验基线") {
		t.Fatalf("failed attempt: %d %s %s", exit, &out, &diag)
	}
	checkEmpty := func(text string) {
		t.Helper()
		first, _, _ := strings.Cut(text, "\n")
		if !strings.Contains(first, "无法评估") || !strings.Contains(text, "跳过") ||
			strings.Contains(text, "原始告警 0") || strings.Contains(text, "已配对 0") || strings.Contains(text, "当前分组") {
			t.Fatalf("lack of evidence presented as a measured result: %s", text)
		}
	}
	checkEmpty(out.String())
	read := func(want int, args ...string) string {
		t.Helper()
		code, text, errText := labRun(t, l.home, append(args, "--settings", l.settings)...)
		if code != want || strings.Contains(text, "已恢复") {
			t.Fatalf("%v: %d %s %s", args, code, text, errText)
		}
		return text
	}
	coverage := read(cli.ExitIncomplete, "coverage")
	checkEmpty(read(cli.ExitIncomplete, "health", "--offline"))
	checkEmpty(read(cli.ExitIncomplete, "health", "--offline", "--focus", "redundancy"))
	for _, want := range []string{"无法连接（unreachable）", "1 台 AC，8 项未完成", "管理网", "失败原因", "health --dry-run"} {
		if !strings.Contains(coverage, want) {
			t.Fatalf("missing %q: %s", want, coverage)
		}
	}
	list := read(cli.ExitOK, "inspect", "assessment", "list")
	if !strings.Contains(list, "0 / ") || !strings.Contains(list, "两轮有效巡检") || !strings.Contains(list, "wireless coverage") {
		t.Fatalf("failed collection counted towards baseline: %s", list)
	}
	if text := read(cli.ExitIncomplete, "inspect", "risk", "compare"); !strings.Contains(text, "不能作为独立证据") {
		t.Fatal(text)
	}
	l.run(cli.ExitOK, [][]step{fullSweep(t)}, "health", "--collect", "--all")
	if text := read(cli.ExitIncomplete, "inspect", "risk", "compare"); !strings.Contains(text, "前一轮") {
		t.Fatal(text)
	}
	l.run(cli.ExitOK, [][]step{fullSweep(t)}, "health", "--collect", "--all")
	l.run(cli.ExitOK, nil, "inspect", "risk", "compare", "--rule", "wireless.radio_busy")
}

func TestCollectAdmission(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		service       bool
		parallel      string
		targets, want int
	}{
		{"settings", false, "", 6, 5},
		{"flag capped by selection", false, "50", 6, 6},
		{"50 active controllers", false, "50", 51, 50},
		{"hosted", true, "50", 6, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			settings := filepath.Join(home, "wireless.yml")
			var body strings.Builder
			body.WriteString("parallel: 5\ncontrollers:\n")
			for i := 1; i <= tc.targets; i++ {
				fmt.Fprintf(&body, "  - {id: ac-%d, host: 192.0.2.%d, name: AC-%d}\n", i, i, i)
			}
			if err := os.WriteFile(settings, []byte(body.String()), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"collect", "--all", "--settings", settings, "--quiet", "--json"}
			if tc.parallel != "" {
				args = append(args, "--parallel", tc.parallel)
			}
			env := []string{"NC_DEVICE_USERNAME=fixture", "NC_DEVICE_PASSWORD=fixture"}
			if tc.service {
				env = append(env, "GATEWORK_SERVICE_LIMITS=1")
			}
			d := collectionTransport{code: failure.CodeAuth}
			var out, diag bytes.Buffer
			code := cli.Run(t.Context(), args, cli.Env{
				Home: home, Environ: env, Stdout: &out, Stderr: &diag,
				Configure: func(o *bootstrap.Options) { o.Transport, o.DisableRecording = &d, true },
			})
			b := d.seen.Load()
			if code == cli.ExitOK || b == nil {
				t.Fatalf("expected budgeted dial failure, exit %d: %s", code, &diag)
			}
			addr := netip.MustParseAddr("192.0.2.1")
			for i := 0; i <= tc.want; i++ {
				_, release, err := b.TryAcquire(t.Context(), addr, 64<<20)
				addr = addr.Next()
				if err == nil {
					defer release()
				}
				if (err == nil) != (i < tc.want) {
					t.Fatalf("dialogue %d, want capacity %d: %v", i+1, tc.want, err)
				}
			}
		})
	}
}
