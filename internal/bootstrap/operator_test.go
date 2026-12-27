package bootstrap_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/wireless/internal/bootstrap"
)

func TestBoundSettingsIgnoreOtherEnvironment(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	layout := nboot.Env{App: "wireless", Home: home}
	dir := filepath.Join(layout.ConfigDir(), "environments")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "lab.yml"), "inventory: devices.yml\n", 0600)
	write(t, filepath.Join(dir, "devices.yml"), "devices:\n - {id: ac, mgmt: 192.0.2.10, platform: h3c_wireless}\n", 0600)
	write(t, layout.ConfigPath(), "environment: other\njournal: other-journal\nsnapshot: invalid-foreign-pin\n", 0600)
	o := bootstrap.Options{OperatorEnvironment: "lab", Offline: true, Home: home, Environ: []string{"GATEWORK_ENVIRONMENT=other"}}
	cfg, err := bootstrap.Load(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Environment == nil || cfg.Environment.Name != "lab" || cfg.Path != "" || cfg.Snapshot != "" || cfg.JournalDir != filepath.Join(layout.ToolDir("lab"), "actions") {
		t.Fatalf("loaded settings outside lab: %s %s %s", cfg.Path, cfg.Snapshot, cfg.JournalDir)
	}
	o.OperatorEnvironment = "default"
	write(t, layout.ConfigPath(), "controllers:\n - {id: foreign, host: 192.0.2.200}\n", 0600)
	cfg, err = bootstrap.Load(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Environment != nil || cfg.DataDir != layout.ToolDir("default") {
		t.Fatalf("implicit default profile selected %v %s", cfg.Environment, cfg.DataDir)
	}
	if _, err := cfg.Targets(t.Context(), nil); !errors.Is(err, bootstrap.ErrConfig) {
		t.Fatalf("standalone service used a static controller: %v", err)
	}
	if _, err := cfg.Dialer(t.Context()); !errors.Is(err, bootstrap.ErrConfig) {
		t.Fatalf("standalone service constructed a device dialer: %v", err)
	}
}
