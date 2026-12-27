package associations_test

import (
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/associations"
	"github.com/gatework/wireless/operator"
	"github.com/gatework/wireless/vendors/h3c"
)

func observed(t *testing.T, run string, dev device.Device, ap string, at time.Time) environment.Member {
	t.Helper()
	m := environment.Member{Device: dev, Receipt: cache.Receipt{Device: dev, Source: cache.SourceCollected}}
	m.Capture.Host = dev.Mgmt
	for _, item := range []struct{ command, file string }{{h3c.CommandClients, "clients.txt"}, {h3c.CommandDot1X, "dot1x.txt"}} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "vendors", "h3c", "testdata", item.file))
		if err != nil {
			t.Fatal(err)
		}
		out := capture.Output{Command: item.command, RecordedAt: at, Raw: strings.ReplaceAll(string(raw), "AP-1F-01", ap)}
		if item.command == h3c.CommandDot1X {
			out.RecordedAt = at.Add(-time.Second)
		}
		m.Capture.Outputs = append(m.Capture.Outputs, out)
	}
	clients := h3c.New(h3c.Options{}).Clients(t.Context(), m.Capture)
	key := cache.DeviceKey(dev, "")
	m.Receipt = ops.Receipt(dev, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionClients, wireless.DimensionDot1X}, m.Capture, cache.SourceCollected, nil)
	for _, s := range clients.Facts {
		if s.APName != ap {
			continue
		}
		for _, subject := range []string{s.MAC.String(), s.IPv4.String()} {
			m.Locations = append(m.Locations, environment.Location{DeviceKey: key, ObservationID: m.SourceObservation(run, clients.Sources), Subject: subject, Kind: "wireless_association", Location: ap, ObservedAt: at})
		}
	}
	return m
}

func TestReplayPinsAssociationAndInventory(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "db.sqlite")
	db, err := environment.OpenWriter(ctx, path, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	dev := device.Device{ID: "ac-a", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform, Site: "west", Labels: map[string]string{"token": "private"}}
	b := device.Device{ID: "ac-b", Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: h3c.Platform, Site: "east"}
	missing := device.Device{ID: "ac-c", Mgmt: netip.MustParseAddr("192.0.2.3"), Platform: h3c.Platform, Site: "west"}
	first := environment.Collection{ID: "first", Module: "wireless", Started: at, Finished: at, Devices: []environment.Member{
		observed(t, "first", dev, "AP-A", at), observed(t, "first", b, "AP-B", at),
		{Device: missing, Receipt: cache.Receipt{Device: missing, Source: cache.SourceUnavailable, Failure: failure.Code("timeout")}},
	}}
	if err := db.Save(ctx, first); err != nil {
		t.Fatal(err)
	}
	dev.Site = "north"
	// The two UTC timestamps sort in the opposite order as bare RFC3339Nano
	// strings, and round to the same millisecond in SQLite date functions.
	later := at.Add(time.Microsecond)
	second := environment.Collection{ID: "second", Module: "wireless", Started: later, Finished: later, Devices: []environment.Member{observed(t, "second", dev, "AP-NEW", later)}}
	if err := db.Save(ctx, second); err != nil {
		t.Fatal(err)
	}
	r, err := associations.Read(ctx, path, "first", "::ffff:192.0.2.10", device.Selector{})
	if err != nil || len(r.Candidates) != 2 || len(r.Controllers) != 3 {
		t.Fatalf("controllers=%d candidates=%d err=%v", len(r.Controllers), len(r.Candidates), err)
	}
	if r.Controllers[0].Device.Labels["token"] != "" || r.Controllers[2].Failure != "timeout" || r.Controllers[2].Status != evidence.StatusNotRequested {
		t.Fatal(r.Controllers)
	}
	for _, c := range r.Candidates {
		if c.AP == "AP-NEW" || !c.ObservedAt.Equal(at) || c.ObservationID == "" || len(c.Stations) != 1 {
			t.Fatal(c)
		}
		s := c.Stations[0]
		if s.IPv4.String() != "192.0.2.10" || s.VLAN != 100 || len(s.Sessions) != 1 || s.Sessions[0].AuthorizedVLAN != 120 || s.Sessions[0].APName != c.AP {
			t.Fatal(s)
		}
		auth := s.Sessions[0]
		if auth.ObservationID != environment.ObservationID("first", c.DeviceKey, 1) || !auth.ObservedAt.Equal(at.Add(-time.Second)) {
			t.Fatalf("authentication inherited client evidence: %+v", auth)
		}
	}
	west, err := device.ParseSelector("site=west")
	if err != nil {
		t.Fatal(err)
	}
	r, err = associations.Read(ctx, path, "first", "0200-5e10-0001", west)
	if err != nil || len(r.Candidates) != 1 || r.Candidates[0].AP != "AP-A" || len(r.Controllers) != 2 || r.Controllers[0].InventoryBasis != "collection" {
		t.Fatalf("wrong pinned selection: %+v %v", r, err)
	}
	req := operator.AssociationRequest{DBPath: path, CollectionID: "first", Subject: "192.0.2.10"}
	diag, err := operator.DiagnoseStation(ctx, req)
	if err != nil || diag.Complete || len(diag.Reports) != 0 || len(diag.Associations.Candidates) != 2 {
		t.Fatal("ambiguous station selected", diag, err)
	}
	req.CollectionID = "second"
	diag, err = operator.DiagnoseStation(ctx, req)
	if err != nil || diag.Complete || len(diag.Reports) != 1 || len(diag.Reasons) == 0 || diag.Reports[0].Controller.Host != dev.Mgmt.String() {
		t.Fatal("missing partial diagnosis", diag, err)
	}
	public := filepath.Join(dir, "public.sqlite")
	if err := environment.Export(ctx, path, public, false); err != nil {
		t.Fatal(err)
	}
	r, err = associations.Read(ctx, public, "first", "192.0.2.10", device.Selector{})
	if err != nil || len(r.Candidates) != 2 || len(r.Candidates[0].Stations) != 0 || r.Controllers[0].InventoryBasis != "identity_only" {
		t.Fatalf("public replay %+v, %v", r, err)
	}
	req.DBPath = public
	diag, err = operator.DiagnoseStation(ctx, req)
	if err != nil || diag.Complete || len(diag.Reports) != 0 {
		t.Fatal("public location became private diagnosis", diag, err)
	}
	north, err := device.ParseSelector("site=north")
	if err != nil {
		t.Fatal(err)
	}
	r, err = associations.Read(ctx, public, "second", "192.0.2.10", north)
	if err != nil || len(r.Controllers) != 1 || r.Controllers[0].InventoryBasis != "public_inventory" ||
		len(r.Candidates) != 1 || r.Candidates[0].AP != "AP-NEW" {
		t.Fatalf("latest public inventory %+v, %v", r, err)
	}
	if _, err := associations.Read(ctx, path, "absent", "192.0.2.10", device.Selector{}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
}

func TestPrivateStationRequiresFreshClientReceipt(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	at := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		want int
	}{
		{"drifted", 0},
		{"partial", 0},
		{"unrelated_failure", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := observed(t, "one", d, "west", at)
			switch tc.name {
			case "drifted":
				m.Receipt.Failure = failure.CodeDrifted
			case "partial":
				m.Receipt.Dimensions[0].Status = evidence.StatusPartial
			case "unrelated_failure":
				m.Receipt.Failure = failure.CodeTimeout
				m.Receipt.Dimensions = append(m.Receipt.Dimensions, cache.DimensionReceipt{
					Dimension: wireless.DimensionConfiguration, Status: evidence.StatusFailed, Source: cache.SourceUnavailable,
				})
			}
			root := t.TempDir()
			run := environment.Collection{ID: "one", Module: "wireless", Started: at, Finished: at, Devices: []environment.Member{m}}
			if err := environment.Publish(t.Context(), root, "test", run); err != nil {
				t.Fatal(err)
			}
			path, err := environment.Path(root, "test")
			if err != nil {
				t.Fatal(err)
			}
			r, err := associations.Read(t.Context(), path, run.ID, "192.0.2.10", device.Selector{})
			if err != nil || len(r.Candidates) != 1 {
				t.Fatalf("candidates=%d err=%v", len(r.Candidates), err)
			}
			if got := len(r.Candidates[0].Stations); got != tc.want {
				t.Fatalf("got %d stations, want %d", got, tc.want)
			}
		})
	}
}
