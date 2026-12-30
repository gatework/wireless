package cli

import (
	"database/sql"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestStoredTunnelSourcesSeparateAttemptAndObservation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name              string
		observed, attempt cache.Source
		want              bool
	}{
		{"late live poll cannot attest reused answers", cache.SourceReused, cache.SourceCollected, false},
		{"late reuse cannot attest live answers", cache.SourceCollected, cache.SourceReused, false},
		{"late live poll keeps newer live batch", cache.SourceCollected, cache.SourceCollected, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			layout := nbootstrap.Env{Home: t.TempDir(), App: "wireless"}
			at := time.Date(2026, 11, 20, 1, 0, 0, 0, time.UTC)
			a := app{env: Env{Home: layout.Home, Now: func() time.Time { return at.Add(time.Minute) }}}
			cfg := bootstrap.Config{Cache: workflow.DefaultPolicy()}
			d := device.Device{ID: "ac", Platform: h3c.Platform, Mgmt: netip.MustParseAddr("192.0.2.1")}
			dims := []evidence.Dimension{wireless.DimensionAccessPoints, wireless.DimensionClients}
			publish := func(id string, observed, finished time.Time, source cache.Source) {
				t.Helper()
				c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
					{Command: h3c.CommandAccessPoints, RecordedAt: observed, Raw: "Total number of APs: 0"},
					{Command: h3c.CommandClients, RecordedAt: observed, Raw: "Total number of clients: 0"},
				}}
				r := ops.Receipt(d, cfg.Vendor(), dims, c, source, nil)
				col := environment.Collection{ID: id, Module: "wireless", Started: observed, Finished: finished,
					Devices: []environment.Member{{Device: d, Capture: c, Receipt: r}}}
				if err := environment.Publish(t.Context(), layout.DataRoot(), layout.EnvironmentName(nil), col); err != nil {
					t.Fatal(err)
				}
			}
			publish("newer", at, at, tc.observed)
			publish("late", at.Add(-time.Minute), at.Add(time.Minute), tc.attempt)
			got, f, _, err := a.storedControllers(t.Context(), &cfg, []device.Device{d}, dims)
			if err != nil || len(got) != 1 || !got[0].RecordedAt().Equal(at) || len(f.Controllers) != 1 || len(f.Controllers[0].Evidence) != 2 {
				t.Fatalf("missing independent current answers: %+v, %v", f, err)
			}
			for _, e := range f.Controllers[0].Evidence {
				if e.AttemptID != "late" || e.CollectionID != "newer" || e.Source != tc.attempt ||
					e.ObservedSource != tc.observed || e.Fallback {
					t.Fatalf("bad source selection: %+v", e)
				}
			}
			pair := f.TunnelSources()[d.Mgmt.String()]
			if (pair.APs != "") != tc.want || pair.APs != pair.Clients || tc.want && pair.APs != "collection/newer" {
				t.Fatalf("pair evidence %+v, want eligible %t", pair, tc.want)
			}
		})
	}
}

func TestPublishedHandoffIncludesFailedControllerAndSanitizesAddresses(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Now().UTC()
	layout := nbootstrap.Env{Home: t.TempDir(), App: "wireless"}
	a := app{env: Env{Now: time.Now}}
	cfg := bootstrap.Config{Environment: &nbootstrap.Environment{Name: "lab"}}
	d := device.Device{ID: "ac", Platform: h3c.Platform, Mgmt: netip.MustParseAddr("192.0.2.1")}
	missing := device.Device{ID: "missing", Platform: h3c.Platform, Mgmt: netip.MustParseAddr("192.0.2.2")}
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: h3c.CommandClients, RecordedAt: now,
		Raw: "Total number of clients: 1\n MAC address : 0200-0000-0010\n IPv4 address : 0.0.0.0\n IPv6 address : fe80::1%privatezone\n AP name : AP-1\n"}}}
	var spool environment.CaptureSpool
	defer spool.Close()
	if err := spool.Put(ctx, c); err != nil {
		t.Fatal(err)
	}
	receipts := []cache.Receipt{
		ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionClients}, c, cache.SourceCollected, nil),
		{Device: missing, Source: cache.SourceUnavailable, Failure: failure.CodeUnreachable},
	}
	res := workflow.Collected{Receipts: receipts}
	col := environment.Collection{ID: "wireless-lab", Module: "wireless", Started: now}
	if err := a.publishCollection(ctx, layout, &cfg, col, &spool, &res); err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(layout.DataRoot(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	ref := environment.CollectionRef{Environment: "lab", Module: col.Module, ID: col.ID}
	for i, r := range receipts {
		m, err := environment.LoadHandoff(ctx, path, ref, r.DeviceKey())
		if err != nil || len(m.Projection) == 0 || strings.Contains(string(m.Projection), "privatezone") || m.Receipt.Failure != r.Failure {
			t.Fatalf("handoff %d: %v", i, err)
		}
	}
	public := filepath.Join(t.TempDir(), "public.sqlite")
	if err := environment.Export(ctx, path, public, false); err != nil {
		t.Fatal(err)
	}
	var count int
	var subject string
	err = environment.Read(ctx, public, func(db *sql.DB) error {
		return errors.Join(db.QueryRowContext(ctx, "SELECT count(*),min(subject) FROM v1_locations").Scan(&count, &subject))
	})
	if err != nil || count != 1 || subject != "02:00:00:00:00:10" {
		t.Fatalf("locations %d %q %v", count, subject, err)
	}
}

func TestStoredControllersRejectAmbiguousAddresses(t *testing.T) {
	t.Parallel()
	layout := nbootstrap.Env{Home: t.TempDir(), App: "wireless"}
	a := app{env: Env{Home: layout.Home, Now: time.Now}}
	cfg := bootstrap.Config{Cache: workflow.DefaultPolicy()}
	at := time.Now().UTC()
	var selected device.Device
	for i, id := range []string{"original", "replacement"} {
		d := device.Device{ID: id, Platform: h3c.Platform, Mgmt: netip.MustParseAddr("192.0.2.1")}
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{
			Command: h3c.CommandClients, RecordedAt: at, Raw: "Total number of clients: 0",
		}}}
		r := ops.Receipt(d, cfg.Vendor(), []evidence.Dimension{wireless.DimensionClients}, c, cache.SourceCollected, nil)
		r.LastAttempt = at
		finished := at.Add(time.Duration(i+1) * time.Minute)
		col := environment.Collection{ID: id, Module: "wireless", Started: at, Finished: finished, Devices: []environment.Member{{Device: d, Capture: c, Receipt: r}}}
		if err := environment.Publish(t.Context(), layout.DataRoot(), layout.EnvironmentName(nil), col); err != nil {
			t.Fatal(err)
		}
		selected = d
	}
	if cs, _, known, err := a.storedControllers(t.Context(), &cfg, nil, nil); !known || len(cs) != 0 || failure.Reason(err) != "ambiguous_controller" {
		t.Fatalf("ambiguous standalone replay returned %d controllers: %v", len(cs), err)
	}
	cs, f, _, err := a.storedControllers(t.Context(), &cfg, []device.Device{selected}, nil)
	if err != nil || len(cs) != 1 || len(f.Controllers) != 1 || f.Controllers[0].Device.ID != selected.ID ||
		!f.Controllers[0].LastAttempt.Equal(at) || !f.Controllers[0].PublishedAt.Equal(at.Add(2*time.Minute)) {
		t.Fatalf("selected identity lost: %+v, %v", f, err)
	}
}
