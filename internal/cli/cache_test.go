package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/wireless/internal/cli"
)

func TestHealthCollectionContract(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name                         string
		args                         []string
		stale                        int
		dial, cancel, json, findings bool
		code                         int
		want                         []string
	}{
		{name: "saved query, fresh", args: []string{"health"}, findings: true, want: []string{"已保存快照", "最早观测"}},
		{name: "saved query, stale and credentials present", args: []string{"health"}, stale: 2, findings: true, want: []string{"过期 2 台"}},
		{name: "forced query rejects old success", args: []string{"health", "--collect", "--parallel", "2"}, stale: 2, dial: true, code: 1, want: []string{"采集快照 2/2", "失败 2"}},
		{name: "selected failed controller with live alias", args: []string{"health", "--select", "AC-1", "--live"}, stale: 2, dial: true, code: 1, want: []string{"采集快照 1/1", "失败 1"}},
		{name: "recent observations reused", args: []string{"health", "--max-age", "10m", "--collect"}, findings: true, want: []string{"复用"}},
		{name: "only stale controller visited", args: []string{"health", "--max-age", "10m", "--collect", "--fail-on", "low"}, stale: 1, dial: true, findings: true, code: 1, want: []string{"采集快照 1/1", "不完整 1 台"}},
		{name: "result includes each receipt", args: []string{"health", "--json", "--collect", "--quiet"}, stale: 1, dial: true, json: true, code: 1},
		{name: "standalone reuse", args: []string{"collect", "--max-age", "10m", "--json"}, json: true, want: []string{"正在读取"}},
		{name: "cancelled with pending device", args: []string{"health", "--collect"}, stale: 2, dial: true, cancel: true, code: 130, want: []string{"采集快照已取消", "执行中 1，未开始 1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			var count atomic.Int32
			go func() {
				for {
					c, e := l.Accept()
					if e != nil {
						return
					}
					count.Add(1)
					if tc.cancel {
						cancel()
					}
					c.Close()
				}
			}()
			dir, now := healthCache(t, tc.stale)
			settings := filepath.Join(t.TempDir(), "wireless.yml")
			conf := fmt.Sprintf("controllers: [{host: 127.0.0.1, name: AC-1}, {host: 127.0.0.2, name: AC-2}]\nparallel: 1\nssh: {port: %d, connect_retries: 0, login_timeout: 250ms}\n", l.Addr().(*net.TCPAddr).Port)
			if slices.Contains(tc.args, "--collect") || slices.Contains(tc.args, "--live") || tc.args[0] == "collect" {
				conf += "snapshot: " + filepath.Join(t.TempDir(), "historical") + "\n"
			}
			if err := os.WriteFile(settings, []byte(conf), 0600); err != nil {
				t.Fatal(err)
			}
			var out, diag bytes.Buffer
			code := cli.Run(ctx, slices.Concat(tc.args, []string{"--settings", settings, "--collection-dir", dir}), cli.Env{
				Home: t.TempDir(), Stdout: &out, Stderr: &diag, Now: func() time.Time { return now },
				Environ: []string{"TERM=dumb", "NC_DEVICE_USERNAME=fixture", "NC_DEVICE_PASSWORD=fixture", "EXPECT_RECORD=off"},
			})
			if code != tc.code || (count.Load() > 0) != tc.dial {
				t.Fatalf("exit %d, connections %d; stderr %q, stdout %.300q", code, count.Load(), &diag, out.String())
			}
			if tc.cancel && out.Len() != 0 || strings.Contains(out.String(), "采集快照") {
				t.Errorf("stdout: %s", &out)
			}
			if !tc.json && strings.Contains(out.String(), "AP 未处于 Run 状态") != tc.findings {
				t.Errorf("unexpected evidence in stdout %q", out.String())
			}
			if tc.json && (!json.Valid(out.Bytes()) || !strings.Contains(out.String(), "receipt")) {
				t.Fatalf("missing receipts: %.600s", &out)
			}
			for _, want := range tc.want {
				if !strings.Contains(diag.String(), want) {
					t.Errorf("missing %q: %s", want, &diag)
				}
			}
			if !tc.dial && strings.Contains(diag.String(), "采集快照 ") {
				t.Error("unexpected acquisition progress")
			}
		})
	}
}

func healthCache(t *testing.T, stale int) (string, time.Time) {
	t.Helper()
	src, err := snapshot.Open(snapshotRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	fixture, ok, err := src.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
	if err != nil || !ok {
		t.Fatalf("load synthetic capture: %t, %v", ok, err)
	}
	dir := t.TempDir()
	cache, err := snapshot.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := fixture.Outputs[0].RecordedAt.Add(time.Minute)
	for i, host := range []string{"127.0.0.1", "127.0.0.2"} {
		d := capture.Capture{Host: netip.MustParseAddr(host), Prompt: fmt.Sprintf("<AC-%d>", i+1),
			Outputs: slices.Clone(fixture.Outputs)}
		if i < stale {
			for j := range d.Outputs {
				d.Outputs[j].RecordedAt = now.Add(-48 * time.Hour)
			}
		}
		if err := cache.Save(t.Context(), d); err != nil {
			t.Fatal(err)
		}
	}
	return dir, now
}
