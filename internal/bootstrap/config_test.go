package bootstrap_test

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/snapshot"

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
cache: {refresh: offline}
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
	if cfg.Parallel != 4 || cfg.Models.Thresholds.EchoLoss != 0.02 ||
		cfg.Models.Roaming.StickyRSSI != 22 || cfg.Models.Roaming.Window == 0 || cfg.History != 72*time.Hour {
		t.Errorf("config = %+v", cfg)
	}
	if _, err := cfg.Dialer(t.Context()); !errors.Is(err, bootstrap.ErrOffline) {
		t.Errorf("dialer: %v", err)
	}
	targets, err := cfg.Targets(t.Context(), []string{"ac-b"})
	if err != nil || len(targets) != 1 || targets[0].Mgmt.String() != "198.51.100.2" {
		t.Errorf("targets = %+v %v", targets, err)
	}
	if _, err := cfg.Targets(t.Context(), []string{"203.0.113.0/24"}); !errors.Is(err, bootstrap.ErrNoTargets) {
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
	write(t, cfg, "cache: {dir: captures}\npolicy: policy.yml\njournal: actions\nssh: {known_hosts: hosts}\n", 0600)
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
	if c.CacheDir != bootstrap.DataPath(filepath.Join(dir, "captures")) || c.PolicyPath != filepath.Join(dir, "policy.yml") || c.JournalDir != bootstrap.DataPath(filepath.Join(dir, "actions")) || c.SSH.KnownHosts != filepath.Join(dir, "hosts") {
		t.Fatal("YAML paths did not resolve beside settings")
	}
	if c.Sources.CacheDirectory != "settings" || c.Sources.Settings != "flag" {
		t.Fatalf("settings source = %+v", c.Sources)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, ".env"), "WIRELESS_CACHE=from-dotenv\nWIRELESS_SNAPSHOT=unrelated\n", 0600)
	for _, opts := range []bootstrap.Options{o, {ConfigPath: cfg, Query: true}, {ConfigPath: cfg, Reuse: true}, {ConfigPath: cfg, Offline: true}} {
		if got := load(opts); got.CacheDir != c.CacheDir || got.Snapshot != "" {
			t.Fatalf("credential loading changed evidence path: %q, %q", got.CacheDir, got.Snapshot)
		}
	}
	o.Environ = []string{"WIRELESS_CACHE=from-process"}
	if got := load(o); got.CacheDir != bootstrap.DataPath(filepath.Join(cwd, "from-process")) || got.Sources.CacheDirectory != "WIRELESS_CACHE" {
		t.Fatal(got.CacheDir, got.Sources)
	}
	legacy := filepath.Join(home, ".local", "share", "wireless")
	current := (nboot.Env{App: "wireless", Home: home}).ToolDir("default")
	o = bootstrap.Options{NoSettings: true}
	if err := os.MkdirAll(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	if got := load(o).CacheDir; got != filepath.Join(current, "cache") {
		t.Fatalf("default cache with an old data directory present: %s", got)
	}
	if err := os.MkdirAll(filepath.Join(home, ".gatework"), 0700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(home, ".gatework", ".env"), "WIRELESS_CACHE=home-dotenv\n", 0600)
	if got := load(bootstrap.Options{}).CacheDir; got != filepath.Join(current, "cache") {
		t.Fatal(got)
	}
	if got := load(o).CacheDir; got != filepath.Join(current, "cache") {
		t.Fatal(got)
	}
}

func TestSnapshotIDPrecedenceAndOfflineDialer(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	dir := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "lab.yml"), "inventory: devices.yml\nenv_file: absent.env\n", 0o600)
	write(t, filepath.Join(dir, "devices.yml"), "devices:\n  - {id: ac1, mgmt: 192.0.2.1, platform: h3c_wireless}\n", 0o600)
	d := device.Device{ID: "ac1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c_wireless"}
	inv, _ := device.New([]device.Device{d})
	src := t.TempDir()
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: "display clock", Raw: "12:00", RecordedAt: time.Now()}}}
	if err := snapshot.WriteExport(t.Context(), filepath.Join(src, d.Mgmt.String()), "lab", d, c); err != nil {
		t.Fatal(err)
	}
	_, set, err := snapshot.ImportSet(t.Context(), filepath.Join((nboot.Env{Home: home}).EnvironmentDir("lab"), "cache"), "lab", inv, src, false)
	if err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(home, "wireless.yml")
	for _, tt := range []struct{ yaml, env, flag string }{
		{set.ID, "", ""}, {"unused-yaml", set.ID, ""}, {"unused-yaml", "unused-env", set.ID},
	} {
		write(t, settings, "environment: lab\nsnapshot: "+tt.yaml+"\n", 0o600)
		o := bootstrap.Options{Home: home, ConfigPath: settings, Environ: []string{"WIRELESS_SNAPSHOT=" + tt.env}, Snapshot: tt.flag}
		cfg, err := bootstrap.Load(t.Context(), o)
		if err != nil || cfg.Snapshot != set.RuntimeDir() {
			t.Fatalf("resolve fixed snapshot: %v", err)
		}
		wantSource := "settings"
		if tt.flag != "" {
			wantSource = "flag"
		} else if tt.env != "" {
			wantSource = "WIRELESS_SNAPSHOT"
		}
		if cfg.Sources.Snapshot != wantSource || cfg.Sources.Refresh != "snapshot" || cfg.Sources.Inventory != "environment" {
			t.Fatalf("fixed source = %+v", cfg.Sources)
		}
		tool := (nboot.Env{Home: home, App: "wireless"}).ToolDir("lab")
		if cfg.DataDir != tool || cfg.JournalDir != filepath.Join(tool, "actions") || cfg.Watch.EventFile != filepath.Join(tool, "events.jsonl") {
			t.Fatalf("environment data: %q journal %q events %q", cfg.DataDir, cfg.JournalDir, cfg.Watch.EventFile)
		}

		if _, err := cfg.Dialer(t.Context()); !errors.Is(err, bootstrap.ErrOffline) {
			t.Fatalf("fixed snapshot dialer: %v", err)
		}
	}
	for _, opts := range []bootstrap.Options{{Live: true, Query: true}, {Current: true, Offline: true}} {
		opts.Home, opts.ConfigPath = home, settings
		cfg, err := bootstrap.Load(t.Context(), opts)
		if err != nil || cfg.Snapshot != "" {
			t.Fatalf("default snapshot overrode requested mode: %v", err)
		}
		opts.Snapshot = set.ID
		if _, err := bootstrap.Load(t.Context(), opts); !errors.Is(err, bootstrap.ErrConfig) {
			t.Fatalf("explicit snapshot conflict: %v", err)
		}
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
	if err := dial(); !errors.Is(err, errRecordingConfig) {
		t.Fatalf("dialer error = %v", err)
	}
	options.DisableRecording = true
	if err := dial(); err != nil {
		t.Fatal(err)
	}
	options.DisableRecording = false
	options.Environ = []string{"EXPECT_RECORD=off"}
	if err := dial(); err != nil {
		t.Fatal(err)
	}
}

func TestToolOverridesOnlyExplicitProfileSSHFields(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	layout := nboot.Env{App: "wireless", Home: home}
	dir := filepath.Join(layout.ConfigDir(), "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "lab.yml"), "inventory: devices.yml\nssh: {port: 2222, command_timeout: 41s, connect_retries: 3}\n", 0600)
	write(t, filepath.Join(dir, "devices.yml"), "devices:\n - {id: ac, mgmt: 192.0.2.10, platform: h3c_wireless}\n", 0600)
	write(t, layout.ConfigPath(), "environment: lab\nssh: {port: 2200, known_hosts: hosts, connect_retries: 0}\nchanges: {require_ticket: true, windows: ['Mon 01:00-05:00']}\n", 0600)
	cfg, err := bootstrap.Load(t.Context(), bootstrap.Options{Home: home, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSH.Port != 2200 || cfg.SSH.CommandTimeout != 41*time.Second || cfg.SSH.ConnectRetries != 0 || cfg.SSH.KnownHosts != filepath.Join(layout.ConfigDir(), "hosts") || cfg.Environment.SSH != cfg.SSH || !cfg.StationPolicy.RequireTicket || len(cfg.StationPolicy.Windows) != 1 {
		t.Fatalf("wrong effective settings %+v", cfg.SSH)
	}
	for _, s := range []string{"max_controllers: -1", "windows: [bad]"} {
		if err := bootstrap.ValidateSettings([]byte("changes: {" + s + "}")); !errors.Is(err, bootstrap.ErrConfig) {
			t.Fatalf("accepted %s: %v", s, err)
		}
	}
}

func TestRedundancySettings(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"absent", "{}", true},
		{"mixed", "redundancy: [{mode: single, devices: [ac1]}, {mode: stack, devices: [ac2]}, {mode: dual, devices: [ac3, ac4]}]", true},
		{"address defaults", "redundancy: [{mode: dual, devices: ['::1', '192.0.2.2']}]", true},
		{"unknown mode", "redundancy: [{mode: auto, devices: [ac1]}]", false},
		{"one endpoint", "redundancy: [{mode: dual, devices: [ac1]}]", false},
		{"physical stack members", "redundancy: [{mode: stack, devices: [ac1, ac2]}]", false},
		{"self", "redundancy: [{mode: dual, devices: [ac1, ac1]}]", false},
		{"overlap", "redundancy: [{mode: single, devices: [ac1]}, {mode: dual, devices: [ac2, ac1]}]", false},
		{"selector", "redundancy: [{mode: single, devices: ['site=lab']}]", false},
		{"no ID", "redundancy: [{mode: single, devices: ['']}]", false},
		{"whitespace", "redundancy: [{mode: single, devices: [' ac1'] }]", false},
		{"typo", "redundancy: [{mode: single, devices: [ac1], device: ac2}]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := bootstrap.ValidateSettings([]byte(tc.body))
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected settings result %v", err)
			}
		})
	}
}
