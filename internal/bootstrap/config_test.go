package bootstrap_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/device"

	"github.com/gatework/expect/record"
	"github.com/gatework/wireless/internal/bootstrap"
)

func write(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func TestLoad(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "wireless.yml"), `
snapshot: ~/snap
parallel: 4
timezone: Asia/Shanghai
controllers:
  - {host: 198.51.100.1, name: AC-A}
  - {host: 198.51.100.2, name: AC-B}
thresholds:
  echo_loss: 0.02
quality:
  slack: {signal: 10}
roaming:
  sticky_rssi: 22
history_days: 3
`, 0o600)
	write(t, filepath.Join(dir, ".env"), "NC_DEVICE_USERNAME=ops\nNC_DEVICE_PASSWORD=pw\n", 0o600)
	home := t.TempDir()
	cfg, err := bootstrap.Load(t.Context(), bootstrap.Options{ConfigPath: filepath.Join(dir, "wireless.yml"), Home: home})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Snapshot != filepath.Join(home, "snap") || cfg.Parallel != 4 || cfg.Models.Thresholds.EchoLoss != 0.02 ||
		cfg.Models.Roaming.StickyRSSI != 22 || cfg.Models.Roaming.Window == 0 || cfg.History != 72*time.Hour {
		t.Errorf("config = %+v", cfg)
	}
	if _, err := cfg.Dialer(t.Context()); !errors.Is(err, bootstrap.ErrOffline) {
		t.Errorf("dialer: %v", err)
	}
	byName, _ := device.ParseSelector("ac-b")
	targets, err := cfg.Targets(t.Context(), byName)
	if err != nil || len(targets) != 1 || targets[0].Mgmt.String() != "198.51.100.2" {
		t.Errorf("targets = %+v %v", targets, err)
	}
	bySubnet, _ := device.ParseSelector("203.0.113.0/24")
	if _, err := cfg.Targets(t.Context(), bySubnet); !errors.Is(err, bootstrap.ErrNoTargets) {
		t.Errorf("no match err = %v", err)
	}
}

func TestLoad_rejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, config, env string
		envMode           os.FileMode
	}{
		{"unknown key", "snapshots: x\n", "", 0o600},
		{"world-readable credentials", "parallel: 1\n", "NC_DEVICE_PASSWORD=pw\n", 0o644},
		{"invalid thresholds", "thresholds: {echo_loss: 3}\n", "", 0o600},
		{"invalid roaming", "roaming: {burst: 1}\n", "", 0o600},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, filepath.Join(dir, "wireless.yml"), tc.config, 0o600)
			if tc.env != "" {
				write(t, filepath.Join(dir, ".env"), tc.env, tc.envMode)
				if err := os.Chmod(filepath.Join(dir, ".env"), tc.envMode); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := bootstrap.Load(t.Context(), bootstrap.Options{ConfigPath: filepath.Join(dir, "wireless.yml")}); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestDialer_requiresCredentials(t *testing.T) {
	t.Parallel()
	cfg, err := bootstrap.Load(t.Context(), bootstrap.Options{Home: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Dialer(t.Context()); !errors.Is(err, bootstrap.ErrCredentials) {
		t.Errorf("err = %v", err)
	}
}

func TestLoadPathsAndPrecedence(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "wireless.yml")
	write(t, cfg, "snapshot: snapshots\ncache: {dir: captures}\npolicy: policy.yml\njournal: actions\nssh: {known_hosts: hosts}\n", 0600)
	load := func(o bootstrap.Options) *bootstrap.Config {
		t.Helper()
		o.Home = home
		c, err := bootstrap.Load(t.Context(), o)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	o := bootstrap.Options{ConfigPath: cfg}
	c := load(o)
	if c.Snapshot != filepath.Join(dir, "snapshots") || c.CacheDir != filepath.Join(dir, "captures") || c.PolicyPath != filepath.Join(dir, "policy.yml") || c.JournalDir != filepath.Join(dir, "actions") || c.SSH.KnownHosts != filepath.Join(dir, "hosts") {
		t.Fatal("YAML paths did not resolve beside settings")
	}
	write(t, filepath.Join(dir, ".env"), "WIRELESS_CACHE=from-dotenv\n", 0600)
	if got := load(o).CacheDir; got != filepath.Join(dir, "captures") {
		t.Fatalf("snapshot opened credentials: %s", got)
	}
	write(t, cfg, "cache: {dir: captures}\n", 0600)
	if got := load(o).CacheDir; got != "from-dotenv" {
		t.Fatal(got)
	}
	o.Environ = []string{"WIRELESS_CACHE=from-process"}
	if got := load(o).CacheDir; got != "from-process" {
		t.Fatal(got)
	}
	legacy := filepath.Join(home, ".local", "share", "wireless")
	current := filepath.Join(home, ".local", "share", "gatework", "wireless")
	latest := filepath.Join(current, "latest")
	o = bootstrap.Options{NoSettings: true}
	for _, tc := range []struct{ create, want string }{{"", current}, {legacy, legacy}, {current, current}} {
		if tc.create != "" {
			if err := os.MkdirAll(tc.create, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if c := load(o); c.CacheDir != latest || c.DataDir != tc.want {
			t.Fatalf("collection %q, data %q", c.CacheDir, c.DataDir)
		}
	}
	if err := os.Mkdir(latest, 0o700); err != nil {
		t.Fatal(err)
	}
	if c := load(o); c.CacheDir != latest || c.DataDir != legacy {
		t.Fatalf("opening the collection changed the legacy run history directory to %q", c.DataDir)
	}
	if err := os.Mkdir(filepath.Join(current, "runs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if c := load(o); c.DataDir != current {
		t.Fatalf("existing run history not selected: %q", c.DataDir)
	}
	if err := os.MkdirAll(filepath.Join(home, ".gatework"), 0700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(home, ".gatework", ".env"), "WIRELESS_CACHE=home-dotenv\n", 0600)
	if got := load(bootstrap.Options{}).CacheDir; got != "home-dotenv" {
		t.Fatal(got)
	}
	if got := load(o).CacheDir; got != latest {
		t.Fatal(got)
	}
}

func TestLiveRecorderUsesMergedEnvironment(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "wireless.yml")
	write(t, path, "{}", 0600)
	write(t, filepath.Join(home, ".env"), "NC_DEVICE_USERNAME=u\nNC_DEVICE_PASSWORD=p\nEXPECT_RECORD=invalid\n", 0600)
	options := bootstrap.Options{Home: home, ConfigPath: path}
	dial := func() error {
		cfg, err := bootstrap.Load(t.Context(), options)
		if err != nil {
			t.Fatal(err)
		}
		_, err = cfg.Dialer(t.Context())
		return err
	}
	if err := dial(); !errors.Is(err, record.ErrConfig) {
		t.Fatalf("dialer error = %v", err)
	}
	options.Recorder = record.Disabled()
	if err := dial(); err != nil {
		t.Fatal(err)
	}
	options.Recorder = nil
	options.Environ = []string{"EXPECT_RECORD=off"}
	if err := dial(); err != nil {
		t.Fatal(err)
	}
}
