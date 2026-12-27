package bootstrap_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/wireless/internal/bootstrap"
)

func TestNetdiscoSelectionRequiresCurrentWirelessIdentities(t *testing.T) {
	t.Parallel()
	if err := bootstrap.ValidateSettings([]byte("netdisco: {platforms: [h3c_wireless, cisco_ios]}")); !errors.Is(err, bootstrap.ErrConfig) {
		t.Fatalf("accepted foreign probe platforms: %v", err)
	}
	var body atomic.Value
	body.Store(`[{"ip":"192.0.2.10","name":"AC-A"},{"ip":"192.0.2.11","name":"SW"}]`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch s := body.Load().(string); {
		case s == "":
			w.WriteHeader(http.StatusServiceUnavailable)
		case r.URL.Query().Get("offset") == "0":
			_, _ = io.WriteString(w, s)
		default:
			_, _ = io.WriteString(w, "[]")
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	settings := filepath.Join(dir, "wireless.yml")
	load := func(mode string) *bootstrap.Config {
		t.Helper()
		write(t, settings, fmt.Sprintf(`controllers: [{host: 192.0.2.20, name: AC-B}]
netdisco:
  url: %s
  allow_insecure_http: true
  cache_mode: %s
  cache_directory: cache
  cache_namespace: fixture
  cache_ttl: 1ns
  fallback_max_age: 1h
  host_overrides: {"192.0.2.10": h3c_wireless, "192.0.2.11": cisco_ios}
`, server.URL, mode), 0600)
		c, err := bootstrap.Load(t.Context(), bootstrap.Options{Home: dir, ConfigPath: settings, Environ: []string{"ND_API_KEY=fixture"}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	cfg := load("prefer")
	devs, err := cfg.Targets(t.Context(), nil)
	if err != nil || len(devs) != 2 || devs[0].Name != "AC-A" || devs[1].Name != "AC-B" {
		t.Fatalf("unexpected scope %+v, %v", devs, err)
	}
	body.Store("")
	for _, mode := range []string{"prefer", "only"} {
		if got, err := load(mode).Targets(t.Context(), nil); len(got) != 0 || failure.Reason(err) != "stale_inventory" {
			t.Fatalf("%s stale inventory returned %d targets: %v", mode, len(got), err)
		}
	}
	body.Store(`[{"ip":"192.0.2.10","name":"AC-A"},{"ip":"192.0.2.10","name":"AC-X"}]`)
	if got, err := cfg.Targets(t.Context(), nil); len(got) != 0 || !errors.Is(err, bootstrap.ErrConfig) {
		t.Fatalf("ambiguous dynamic selection returned %d targets: %v", len(got), err)
	}
}
