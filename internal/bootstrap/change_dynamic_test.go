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
	"time"

	"github.com/gatework/netops/v2/device"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

func TestStationNetdiscoRechecksWithoutCache(t *testing.T) {
	t.Parallel()
	const present = `[{"ip":"192.0.2.10","name":"AC-A","model":"WX"}]`
	var result atomic.Value
	result.Store(present)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := result.Load().(string)
		switch {
		case body == "":
			w.WriteHeader(http.StatusServiceUnavailable)
		case r.URL.Query().Get("offset") == "0":
			_, _ = io.WriteString(w, body)
		default:
			_, _ = io.WriteString(w, "[]")
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	settings := filepath.Join(dir, "wireless.yml")
	load := func(mode string) *bootstrap.Config {
		t.Helper()
		write(t, settings, fmt.Sprintf(`netdisco:
  url: %s
  allow_insecure_http: true
  cache_mode: %s
  cache_directory: cache
  cache_namespace: fixture
  host_overrides: {"192.0.2.10": h3c_wireless}
`, server.URL, mode), 0600)
		cfg, err := bootstrap.Load(t.Context(), bootstrap.Options{Home: dir, ConfigPath: settings, Environ: []string{"ND_API_KEY=fixture"}})
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cfg := load("prefer")
	ds, err := cfg.Targets(t.Context(), nil)
	if err != nil || len(ds) != 1 {
		t.Fatal(ds, err)
	}
	scope := workflow.StationScope{Index: wireless.NewIndex(), Controllers: ds}
	m := wireless.MAC{2, 0, 0, 0, 0, 1}
	targets := []wireless.Target{{MAC: m}}
	plans, err := scope.StationPlans(action.KindBlock, targets, cfg.Vendor(), time.Now().UTC(), "test", "")
	if err != nil {
		t.Fatal(err)
	}
	review := &bootstrap.StationReview{Plans: plans, Selection: cfg.StationSelection(scope, []string{m.H3C()}, targets)}
	if err := cfg.CheckStationScope(t.Context(), review, nil); err != nil {
		t.Fatal(err)
	}
	if err := cfg.CheckStationScope(t.Context(), review, func(string, device.Device) bool { return false }); !errors.Is(err, bootstrap.ErrNoTargets) {
		t.Fatalf("denied dynamic scope: %v", err)
	}
	for _, body := range []string{"", "[]", `[{"ip":"192.0.2.10","name":"AC-B","model":"WX"}]`,
		`[{"ip":"192.0.2.10","name":"AC-A","model":"WX"},{"ip":"192.0.2.10","name":"AC-B","model":"WX"}]`} {
		result.Store(body)
		if err := cfg.CheckStationScope(t.Context(), review, nil); err == nil {
			t.Fatalf("accepted stale or ambiguous dynamic inventory %q", body)
		}
	}
	result.Store(present)
	if err := load("only").CheckStationScope(t.Context(), review, nil); !errors.Is(err, action.ErrInvalid) {
		t.Fatalf("cache-only should not authorize changes: %v", err)
	}
	local, err := loadSettings(t, "controllers: [{host: 192.0.2.10, name: AC-A, model: WX}]")
	if err != nil || !errors.Is(local.CheckStationScope(t.Context(), review, nil), action.ErrInvalid) {
		t.Fatalf("replaced dynamic inventory: %v", err)
	}
}
