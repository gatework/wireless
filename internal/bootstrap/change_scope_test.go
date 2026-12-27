package bootstrap_test

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

func TestStationStaticInventoryRechecked(t *testing.T) {
	t.Parallel()
	const initial = "controllers: [{id: ac, host: 192.0.2.10, site: east, labels: {view: ops}}]"
	cfg, err := loadSettings(t, initial)
	if err != nil {
		t.Fatal(err)
	}
	scope := workflow.StationScope{Controllers: cfg.Controllers, Index: wireless.NewIndex()}
	inputs := []string{"0200-5e10-0001"}
	targets, issues, err := scope.Resolve(inputs, false)
	if err != nil || len(issues) > 0 {
		t.Fatal(issues, err)
	}
	plans, err := scope.StationPlans(action.KindBlock, targets, cfg.Vendor(), time.Now().UTC(), "test", "")
	if err != nil {
		t.Fatal(err)
	}
	review := &bootstrap.StationReview{Plans: plans, Selection: cfg.StationSelection(scope, inputs, targets)}
	if err := cfg.CheckStationScope(t.Context(), review, nil); err != nil {
		t.Fatal(err)
	}
	if !cfg.StationAllowed(t.Context(), review, plans[0].Target()) {
		t.Fatal("initial scope not authorized")
	}
	for _, tc := range []struct {
		body string
		read bool
	}{
		{"controllers: []", false},
		{initial + "\nchanges: {require_ticket: true}", true},
	} {
		write(t, cfg.Path, tc.body, 0600)
		if cfg.StationAllowed(t.Context(), review, plans[0].Target()) {
			t.Fatalf("allowed after settings change: %s", tc.body)
		}
		if got := cfg.StationReadAllowed(t.Context(), review, plans[0].Target()); got != tc.read {
			t.Fatalf("read=%t after settings change: %s", got, tc.body)
		}
	}
	for _, body := range []string{
		"controllers: []",
		"controllers: [{id: moved, host: 192.0.2.10, labels: {view: ops}}]",
		"controllers: [{id: ac, host: 192.0.2.11, labels: {view: ops}}]",
		"controllers: [{id: ac, host: 192.0.2.10, labels: {view: other}}]",
	} {
		current, err := loadSettings(t, body)
		if err != nil {
			t.Fatal(err)
		}
		if err := current.CheckStationScope(t.Context(), review, nil); !errors.Is(err, action.ErrInvalid) {
			t.Errorf("changed inventory %q: %v", body, err)
		}
	}
	west, err := loadSettings(t, "controllers: [{id: ac, host: 192.0.2.10, site: west, labels: {view: ops}}]")
	if err != nil {
		t.Fatal(err)
	}
	allow := func(module string, d device.Device) bool { return module == "wireless" && d.Site == "east" }
	if err := cfg.CheckStationScope(t.Context(), review, allow); err != nil {
		t.Fatal(err)
	}
	if err := west.CheckStationScope(t.Context(), review, allow); !errors.Is(err, bootstrap.ErrNoTargets) {
		t.Errorf("authorization used stale site: %v", err)
	}
}
