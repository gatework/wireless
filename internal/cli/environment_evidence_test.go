package cli

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"
	wire "github.com/gatework/netparse/observation"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestPublishedLocationEvidence(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	for _, tc := range []struct {
		name      string
		locations int
		sightings int
	}{
		{"complete", 3, 1},
		{"sibling_timeout", 3, 1},
		{"reused", 0, 0},
		{"partial", 0, 1},
		{"drifted", 0, 0},
		{"ap_replaced", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, at := t.Context(), time.Now().UTC()
			dims := []evidence.Dimension{wireless.DimensionClients}
			c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: h3c.CommandClients, RecordedAt: at,
				Raw: "Total number of clients: 1\nMAC address: 0200-5e10-0001\nIPv4 address: 192.0.2.10\nIPv6 address: 2001:db8::10\nAP name: west\nAP ID: 1\nSSID: staff\nRadio ID: 1\n"}}}
			source := cache.SourceCollected
			switch tc.name {
			case "ap_replaced":
				dims = append(dims, wireless.DimensionAccessPoints)
				c.Outputs = append(c.Outputs, capture.Output{Command: h3c.CommandAccessPoints, RecordedAt: at,
					Raw: "Total number of APs: 1\nAP name: west\nAP ID: 2\nState: Run\nMAC address: 0200-5e20-0002\n"})
			case "reused":
				source = cache.SourceReused
			}
			r := ops.Receipt(d, h3c.New(h3c.Options{}), dims, c, source, nil)
			switch tc.name {
			case "sibling_timeout":
				r.Failure = failure.CodeTimeout
				r.Dimensions = append(r.Dimensions, cache.DimensionReceipt{Dimension: wireless.DimensionConfiguration,
					Status: evidence.StatusFailed, Source: cache.SourceUnavailable})
			case "drifted":
				r.Failure = failure.CodeDrifted
			case "partial":
				r.Failure = failure.CodeIncomplete
				r.Dimensions[0].Status = evidence.StatusPartial
			}
			m, err := environment.AttestedMember(r, c)
			if err != nil {
				t.Fatal(err)
			}
			if err := projectMember(ctx, "one", &m); err != nil {
				t.Fatal(err)
			}
			if got := len(m.Locations); got != tc.locations {
				t.Errorf("locations=%d want=%d", got, tc.locations)
			}
			for _, loc := range m.Locations {
				if loc.ObservationID != environment.ObservationID("one", r.DeviceKey(), 0) || loc.Location != "west" || !loc.ObservedAt.Equal(at) {
					t.Fatal("unattested location")
				}
			}
			var p wire.Projection
			if err := json.Unmarshal(m.Projection, &p); err != nil {
				t.Fatal(err)
			}
			if tc.name == "drifted" && len(p.Snapshot.Bindings) != 0 {
				t.Error("unverified controller provided endpoint bindings")
			}
			var spool environment.CaptureSpool
			defer spool.Close()
			if err := spool.Put(ctx, c); err != nil {
				t.Fatal(err)
			}
			cfg := bootstrap.Config{CacheDir: t.TempDir()}
			if err := projectSightings(ctx, &cfg, &spool, workflow.Collected{CollectionID: "one", Receipts: []cache.Receipt{r}}); err != nil {
				t.Fatal(err)
			}
			obs, err := cfg.Sightings().Read(ctx, at, nil)
			if err != nil || len(obs) != tc.sightings || len(obs) == 1 && obs[0].Incomplete != (tc.name == "partial") {
				t.Fatalf("invalid journal, count=%d err=%v", len(obs), err)
			}
		})
	}
}

func TestFixedCaptureRejectsMismatchedSession(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	inv, _ := device.New([]device.Device{d})
	at := time.Now().UTC()
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
		{Command: h3c.CommandClients, Raw: "Total number of clients: 0", RecordedAt: at, CollectionID: "one", Identity: cache.IdentityMismatch},
		{Command: h3c.CommandDot1X, Raw: "Total connections: 0", RecordedAt: at, CollectionID: "two", Identity: cache.IdentityMatched},
	}}
	src := t.TempDir()
	if err := snapshot.WriteExport(ctx, filepath.Join(src, c.Host.String()), "lab", d, c); err != nil {
		t.Fatal(err)
	}
	_, set, err := snapshot.ImportSet(ctx, t.TempDir(), "lab", inv, src, false)
	if err != nil {
		t.Fatal(err)
	}
	v := h3c.New(h3c.Options{})
	a := app{}
	got, _, err := a.fixedCapture(ctx, set, v, d, []evidence.Dimension{wireless.DimensionClients})
	if !got.Empty() || failure.Primary(err) != failure.CodeDrifted {
		t.Fatalf("mismatched capture returned %d replies, err=%v", len(got.Outputs), err)
	}
	got, _, err = a.fixedCapture(ctx, set, v, d, []evidence.Dimension{wireless.DimensionDot1X})
	if _, ok := got.Answer(h3c.CommandDot1X); !ok || err != nil {
		t.Fatalf("independent table lost, err=%v", err)
	}
}
