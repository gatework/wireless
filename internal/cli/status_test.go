package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestFlatStatusRequiresMatchingSelection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	old := device.Device{ID: "ac-1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform, Labels: map[string]string{"view": "old"}}
	r := cache.Receipt{Device: old, Source: cache.SourceCollected}
	if err := store.SetStatus(ctx, old.Mgmt, cache.Status{Receipt: &r}); err != nil {
		t.Fatal(err)
	}
	d, err := cachedIdentity(ctx, store, old.Mgmt)
	if err != nil || d.ID != old.ID || d.Labels["view"] != "old" {
		t.Fatalf("lost archived identity %+v: %v", d, err)
	}
	current := old.Clone()
	current.Labels["view"] = "new"
	cfg := &bootstrap.Config{}
	a := app{known: map[netip.Addr]device.Device{old.Mgmt: current}}
	selected := []device.Device{current}
	_, status, err := a.flatStatus(ctx, cfg, store, selected)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := status(ctx, old.Mgmt); ok || failure.Reason(err) != "receipt_identity_mismatch" {
		t.Fatalf("foreign status returned: %v", err)
	}
	c := capture.Capture{Host: old.Mgmt, DeviceKey: r.DeviceKey(), Outputs: []capture.Output{
		{Command: h3c.CommandClients, Raw: "Total number of clients: 0", RecordedAt: time.Now()},
	}}
	if err := store.Save(ctx, c); err != nil {
		t.Fatal(err)
	}
	if cs, _, err := a.flatStatus(ctx, cfg, store, selected); len(cs) != 0 || failure.Reason(err) != "capture_identity_mismatch" {
		t.Fatalf("foreign captures returned: %d, %v", len(cs), err)
	}
}

func TestStatusShowsConfigurationSources(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	var out, diag bytes.Buffer
	env := Env{Stdout: &out, Stderr: &diag, Home: home, Environ: []string{"WIRELESS_CACHE=fallback", "NC_DEVICE_PASSWORD=test-secret"}}
	args := []string{"status", "--offline", "--no-settings", "--json", "--cache-dir", "~/selected"}
	code := Run(t.Context(), args, env)
	var doc struct {
		Result struct {
			Cache   string            `json:"cache_dir"`
			Sources bootstrap.Sources `json:"configuration_sources"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != ExitOK || bytes.Contains(out.Bytes(), []byte("test-secret")) {
		t.Fatalf("status failed or exposed credentials, exit %d: %v", code, err)
	}
	s := doc.Result.Sources
	if doc.Result.Cache != bootstrap.DataPath(filepath.Join(home, "selected")) || s.CacheDirectory != "flag" || s.Settings != "disabled" || s.Refresh != "offline" {
		t.Fatalf("unresolved sources: %+v", doc.Result)
	}
}
