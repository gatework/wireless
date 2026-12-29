package bootstrap_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/roam"
)

func TestWirelessLayoutRetainsHistoryAfterCacheRemoval(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	ctx := t.Context()
	e := nboot.Env{App: "wireless", Home: t.TempDir(), Environ: map[string]string{"GATEWORK_HOME": root}}
	opts := bootstrap.Options{Offline: true, Home: e.Home, Environ: []string{"GATEWORK_HOME=" + root}}
	c, err := bootstrap.Load(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "environments", "default")
	if c.SSH.KnownHosts != filepath.Join(dir, "config", "known_hosts") {
		t.Fatalf("unexpected trust file %q", c.SSH.KnownHosts)
	}
	if c.CacheDir != filepath.Join(dir, "cache", "wireless") || c.JournalDir != filepath.Join(dir, "data", "changes", "wireless") || c.Watch.EventFile != filepath.Join(dir, "data", "events", "wireless", "events.jsonl") {
		t.Fatalf("cache %s changes %s events %s", c.CacheDir, c.JournalDir, c.Watch.EventFile)
	}
	if _, err := c.RecentRuns(ctx, "watch"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read changed layout: %v", err)
	}
	h, err := c.Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Record(ctx, job.Run{Job: "watch"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "data", "jobs", "wireless", store.Name("watch")+".json")); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	if err := c.Sightings().Append(ctx, []roam.Observation{{At: now, MAC: mac, AP: "lab"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "data", "observations", "wireless", "sightings", now.Format("2006-01-02")+".jsonl")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Store(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "cache")); err != nil {
		t.Fatal(err)
	}
	c, err = bootstrap.Load(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Sightings().Read(ctx, now.Add(-time.Second), func(o roam.Observation) bool { return o.MAC == mac })
	if err != nil || len(got) != 1 || got[0].AP != "lab" {
		t.Fatalf("history %v %v", got, err)
	}
	runs, err := c.RecentRuns(ctx, "watch")
	if err != nil || len(runs) != 1 {
		t.Fatalf("jobs %v %v", runs, err)
	}
}

func TestWirelessLayoutLegacyParallel(t *testing.T) {
	t.Parallel()
	e := nboot.Env{App: "wireless", Environ: map[string]string{"GATEWORK_HOME": t.TempDir()}}
	for _, value := range []string{"8", "50"} {
		if err := bootstrap.ValidateLayoutSettings(e, []byte("parallel: "+value)); err != nil {
			t.Errorf("valid legacy parallel %s: %v", value, err)
		}
	}
	for _, value := range []string{"null", "0", "-1", "2.5", "'8'"} {
		if err := bootstrap.ValidateLayoutSettings(e, []byte("parallel: "+value)); err == nil {
			t.Errorf("accepted invalid parallel %s", value)
		}
	}
}

func TestWirelessLayoutRejectsStorageOverrides(t *testing.T) {
	t.Parallel()
	e := nboot.Env{App: "wireless", Environ: map[string]string{"GATEWORK_HOME": t.TempDir()}}
	for _, body := range []string{"ssh: {login_timeout: 2s}", "cache: {timeout: 45s}", "cache: {dir: /tmp/old}", "journal: actions", "watch: {events: {file: /tmp/old}}", "environment: prod", "policy: ../../other.yml", "ssh: {known_hosts: /tmp/other}", "netdisco: {cache_directory: old}"} {
		if err := bootstrap.ValidateLayoutSettings(e, []byte(body)); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
	if err := bootstrap.ValidateLayoutSettings(e, []byte("watch: {events: {file: '-'}}")); err != nil {
		t.Fatal(err)
	}
}

func TestWirelessLayoutRejectsNestedLinks(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	e := nboot.Env{App: "wireless", Environ: map[string]string{"GATEWORK_HOME": root}}
	paths := e.Paths("")
	for _, path := range []string{filepath.Join(paths.Observations(), "sightings"), filepath.Join(paths.Changes(), "plans"), filepath.Join(paths.Events(), "events.jsonl")} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(t.TempDir(), path); err != nil {
			t.Fatal(err)
		}
		if _, err := bootstrap.Load(t.Context(), bootstrap.Options{Offline: true, Environ: []string{"GATEWORK_HOME=" + root}}); err == nil {
			t.Errorf("accepted %q", path)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWirelessLayoutReportsSharedControllerCache(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "gatework.yml"), "layout_version: 4\n", 0600)
	config := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(config, 0700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(config, "environment.yml"), "inventory: devices.yml\n", 0600)
	write(t, filepath.Join(config, "devices.yml"), "devices: [{id: ac, mgmt: 192.0.2.10, platform: h3c_wireless}]\n", 0600)
	cfg, err := bootstrap.Load(t.Context(), bootstrap.Options{Offline: true, Environ: []string{"GATEWORK_HOME=" + root, "GATEWORK_ENVIRONMENT=lab"}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CacheDir != filepath.Join(root, "environments", "lab", "cache", "shared") || cfg.Sources.CacheDirectory != "layout" {
		t.Errorf("reported cache %q from %q", cfg.CacheDir, cfg.Sources.CacheDirectory)
	}
}

func TestManagedWirelessTrustOverlay(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "gatework.yml"), "layout_version: 4\n", 0600)
	layout := nboot.Env{App: "wireless", Environ: map[string]string{"GATEWORK_HOME": root}}
	opts := bootstrap.Options{Offline: true, Environ: []string{"GATEWORK_HOME=" + root}}
	dir := layout.ConfigDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "devices.yml"), "devices: [{id: ac, mgmt: 192.0.2.10, platform: h3c_wireless}]\n", 0600)
	write(t, filepath.Join(dir, "environment.yml"), "inventory: devices.yml\n", 0600)
	write(t, layout.ConfigPath(), "ssh: {host_key_policy: replace}\n", 0600)
	if _, err := bootstrap.Load(t.Context(), opts); !errors.Is(err, nboot.FieldError("ssh")) {
		t.Fatalf("module transport override accepted: %v", err)
	}
	write(t, layout.ConfigPath(), "{}\n", 0600)
	write(t, filepath.Join(dir, "environment.yml"), "inventory: devices.yml\nssh: {host_key_policy: replace}\n", 0600)
	if _, err := bootstrap.Load(t.Context(), opts); !errors.Is(err, nboot.ErrConfig) {
		t.Fatalf("implicit file allowed for replace: %v", err)
	}
	write(t, filepath.Join(dir, "environment.yml"), "inventory: devices.yml\nssh: {known_hosts: trusted, host_key_policy: replace}\n", 0600)
	c, err := bootstrap.Load(t.Context(), opts)
	if err != nil || c.SSH.KnownHosts != filepath.Join(dir, "trusted") {
		t.Fatalf("explicit trust file not inherited: %v", err)
	}
}
