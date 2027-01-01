package inspect

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
)

func TestSelectionGuard(t *testing.T) {
	t.Parallel()
	r := stationReader(t, stationTable(stationRow("0200-0000-0010", "192.0.2.10")), stationTable())
	other := stationReader(t, stationTable(), stationTable())
	ctx := WithCollectionGuard(t.Context())
	query := Query{Operation: "client.associations"}
	page, err := r.ResolveCollection(ctx, query)
	if err != nil || len(page.Rows) != 1 || !page.Rows[0].Recommended || page.Scope.Devices != 2 {
		t.Fatalf("setup: %+v, %v", page, err)
	}
	q := Query{CollectionID: page.Rows[0].CollectionID, Target: "192.0.2.10"}
	for _, tc := range []struct {
		name   string
		change func(*Reader, *Query)
	}{
		{"fewer", func(r *Reader, _ *Query) { r.Devices = r.Devices[:1] }},
		{"replaced", func(r *Reader, _ *Query) { r.Devices[1].ID = "replacement" }},
		{"environment", func(r *Reader, _ *Query) { r.Environment = "another" }},
		{"database", func(r *Reader, _ *Query) { r.Path = other.Path }},
		{"receipt", func(_ *Reader, q *Query) { q.CollectionID = "different" }},
		{"revoked", func(r *Reader, _ *Query) { r.Authorize = func(d device.Device) bool { return d.ID == "ac0" } }},
		{"archived only", func(r *Reader, _ *Query) {
			r.Devices[1].Site = "current"
			r.Authorize = func(d device.Device) bool { return d.ID == "ac0" || d.Site == "current" }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			next, args := *r, q
			next.Devices = slices.Clone(r.Devices)
			tc.change(&next, &args)
			p, err := next.Associations(ctx, args)
			if !errors.Is(err, environment.ErrGenerationChanged) || p.Total != 0 || len(p.Rows) != 0 {
				t.Fatalf("changed scope returned evidence: %+v, %v", p, err)
			}
		})
	}
	reordered := *r
	reordered.Devices = slices.Clone(r.Devices)
	slices.Reverse(reordered.Devices)
	if p, err := reordered.Associations(ctx, q); err != nil || p.Total != 1 || p.Scope.Devices != 2 {
		t.Fatalf("stable selection: %+v %v", p, err)
	}
	if _, err := r.ResolveCollection(ctx, query); !errors.Is(err, environment.ErrGenerationChanged) {
		t.Fatal("second discovery replaced the selection")
	}
	reordered.Devices = reordered.Devices[1:]
	if p, err := reordered.Associations(t.Context(), q); err != nil || p.Total != 1 || p.Scope.Devices != 1 {
		t.Fatalf("independent pinned read: %+v %v", p, err)
	}
}

func TestSelectionGuardAP(t *testing.T) {
	t.Parallel()
	r := stationSamples(t, 0, tunnelSample(t, "Master"), tunnelSample(t, "Backup"))
	key := cache.DeviceKey(r.Devices[0], "")
	for _, q := range []Query{{Operation: "ap.get"}, {Operation: "ap.peers", DeviceKey: key}, {Operation: "ap.list", DeviceKey: key}} {
		ctx := WithCollectionGuard(t.Context())
		p, err := r.ResolveCollection(ctx, q)
		if err != nil || len(p.Rows) != 1 || !p.Rows[0].Recommended {
			t.Fatalf("setup: %+v, %v", p, err)
		}
		id := p.Rows[0].CollectionID
		if keys, err := r.members(ctx, id, key); err != nil || !slices.Equal(keys, []string{key}) {
			t.Fatalf("AP selection failed: %v %v", keys, err)
		}
		keys, err := r.members(ctx, id, "")
		if q.Operation == "ap.list" {
			if !errors.Is(err, errSelectionChanged) {
				t.Fatal("expanded a single device query")
			}
		} else if err != nil || len(keys) != 2 {
			t.Fatalf("lost AP peer: %v %v", keys, err)
		}
	}
}
