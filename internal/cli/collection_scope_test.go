package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

func TestManagedCollectionScope(t *testing.T) {
	t.Parallel()
	home := filepath.Join(t.TempDir(), "gatework")
	dir := filepath.Join(home, "environments", "lab", "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for file, data := range map[string]string{
		filepath.Join(home, "gatework.yml"):   "layout_version: 4\ncollect: {parallel: 50}\n",
		filepath.Join(dir, "environment.yml"): "inventory: devices.yml\nssh: {command_timeout: 45s, login_timeout: 13s}\ncollect: {max_parallel: 50, modules: {wireless: {parallel: 10, device_timeout: 3m}}}\nfreshness: {runtime: 5m, running_config: 2h}\n",
		filepath.Join(dir, "devices.yml"):     "devices: [{id: ac, mgmt: 192.0.2.10, platform: h3c_wireless}]\n",
	} {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	opts := bootstrap.Options{Home: t.TempDir(), Offline: true, Environ: []string{"GATEWORK_HOME=" + home, "GATEWORK_ENVIRONMENT=lab"}}
	ctx := t.Context()
	cfg, err := bootstrap.Load(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Parallel != 10 || cfg.Cache.Timeout != 3*time.Minute {
		t.Fatalf("incorrect managed worker settings %d/%s", cfg.Parallel, cfg.Cache.Timeout)
	}
	var out, diag bytes.Buffer
	code := Run(ctx, []string{"health", "--dry-run", "--all"}, Env{Home: opts.Home, Environ: opts.Environ, Stdout: &out, Stderr: &diag})
	for _, want := range []string{"采集维度 8 项", "IP 冲突记录", "登录 13s", "单条命令 45s", "每台 AC 3m0s", "共 1 台 AC"} {
		if code != ExitOK || !strings.Contains(out.String(), want) {
			t.Fatalf("managed health preview missing %s: %d %s %s", want, code, &out, &diag)
		}
	}
	a := &app{}
	for _, tt := range []struct {
		kind         string
		maxAge, want time.Duration
	}{
		{"runtime", time.Hour, 5 * time.Minute},
		{"both", 24 * time.Hour, 5 * time.Minute},
		{"running-config", 24 * time.Hour, 2 * time.Hour},
		{"runtime", time.Minute, time.Minute},
		{"both", 0, 0},
	} {
		cmd := &cobra.Command{}
		var flags collectionFlags
		flags.bind(cmd)
		if err := cmd.ParseFlags([]string{"--all", "--kind", tt.kind}); err != nil {
			t.Fatal(err)
		}
		dims, err := flags.resolve(a, cmd, true)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := a.collectionPlan(ctx, cfg, dims, 0, tt.maxAge, true)
		var req workflow.CollectRequest
		plan.configure(&req)
		if req.MaxAge != tt.want || req.Timeout != 3*time.Minute || req.Workers != 1 {
			t.Fatalf("collection did not use preview policy: %+v", req)
		}
		if err != nil || plan.Kind != tt.kind || plan.Plan.MaxAge != tt.want.String() || plan.maxAge != tt.want || plan.Plan.Parallel != 1 {
			t.Fatalf("%s %+v %v", tt.kind, plan, err)
		}
	}
	_, finish, err := nboot.BeginCollection(ctx, cfg.Environment, "wireless", "wireless", 10)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if _, done, err := cfg.BeginRead(ctx); err != nil {
		t.Fatal(err)
	} else {
		done()
	}
	cfg.Cache.Mode = workflow.ModeLive
	if _, done, err := cfg.BeginRead(ctx); failure.Primary(err) != failure.CodeBusy {
		if done != nil {
			done()
		}
		t.Fatalf("live query bypassed concurrent publication: %v", err)
	}
}

func TestCollectionKindResultAndScope(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"--kind", "runtime", "--dimension", string(wireless.DimensionClients)}, {"--parallel", "0"}, {"--kind", "archive"}} {
		cmd := &cobra.Command{}
		var f collectionFlags
		f.bind(cmd)
		if err := cmd.ParseFlags(args); err != nil {
			t.Fatal(err)
		}
		if _, err := f.resolve(&app{}, cmd, true); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	body, err := json.Marshal(collectResult{Kind: "runtime", Concurrency: &nboot.ResolvedCollection{Parallel: 10}})
	var result map[string]any
	if err != nil || json.Unmarshal(body, &result) != nil || result["kind"] != "runtime" || result["concurrency"] == nil || result["summary"] == nil {
		t.Fatalf("incomplete result: %s", body)
	}
}
