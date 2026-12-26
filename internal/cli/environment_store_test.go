package cli

import (
	"database/sql"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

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
