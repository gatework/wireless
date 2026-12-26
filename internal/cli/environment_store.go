package cli

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"time"

	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

func (a *app) publishCollection(ctx context.Context, layout nbootstrap.Env, cfg *bootstrap.Config, c environment.Collection, spool *environment.CaptureSpool, res *workflow.Collected) error {
	if layout.DataRoot() == "" || len(res.Receipts) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	c.Finished = a.env.Now()
	vendor := cfg.Vendor()
	err := environment.PublishStream(ctx, layout.DataRoot(), layout.EnvironmentName(cfg.Environment), c, spool.Members(ctx, res.Receipts, func(m *environment.Member) {
		wirelessLocations(c.ID, m, vendor.Clients(ctx, m.Capture))
	}))
	if err == nil {
		res.CollectionID = c.ID
	}
	return err
}

func wirelessLocations(id string, m *environment.Member, clients evidence.Observation[wireless.Client]) {
	if !clients.Status.Usable() {
		return
	}
	ref := m.SourceObservation(id, clients.Sources)
	for _, client := range clients.Facts {
		if client.APName == "" {
			continue
		}
		loc := environment.Location{DeviceKey: m.Receipt.DeviceKey(), ObservationID: ref, Kind: "wireless_association", Location: client.APName, ObservedAt: clients.ObservedAt}
		if !client.MAC.IsZero() {
			loc.Subject = client.MAC.String()
			m.Locations = append(m.Locations, loc)
		}
		for _, ip := range []netip.Addr{client.IPv4, client.IPv6} {
			if ip.IsValid() {
				loc.Subject = ip.Unmap().String()
				m.Locations = append(m.Locations, loc)
			}
		}
	}
}

func (a *app) storedControllers(ctx context.Context, cfg *bootstrap.Config, targets []device.Device, dims []evidence.Dimension) ([]capture.Capture, workflow.Freshness, bool, error) {
	layout := nbootstrap.Env{App: "wireless", Home: a.env.Home, Environ: nbootstrap.Environ(a.env.Environ)}
	if layout.DataRoot() == "" {
		return nil, workflow.Freshness{}, false, nil
	}
	path, err := environment.Path(layout.DataRoot(), layout.EnvironmentName(cfg.Environment))
	if err != nil {
		return nil, workflow.Freshness{}, false, err
	}
	requested := wireless.Dimensions()
	if len(dims) > 0 {
		requested = append(slices.Clone(dims), wireless.DimensionConfiguration, wireless.DimensionBSS)
	}
	members, err := observations.Current(ctx, path, targets, requested)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, workflow.Freshness{}, false, nil
	}
	if err != nil || len(members) == 0 {
		return nil, workflow.Freshness{}, false, err
	}
	var captures []capture.Capture
	var devices []device.Device
	excluded := map[netip.Addr]bool{}
	failures := map[netip.Addr]*environment.Member{}
	for i := range members {
		m := &members[i]
		if a.exclude && a.selector.Excludes(m.Device, sysnameOf(m.Capture.Prompt)) {
			excluded[m.Device.Mgmt] = true
			delete(a.selected, m.Device.Mgmt)
			continue
		}
		devices = append(devices, m.Device)
		if !m.Capture.Empty() {
			if a.station != nil {
				a.station.inspect(ctx, m.Capture)
			}
			captures = append(captures, m.Capture)
		}
		if m.Receipt.Failure != "" {
			failures[m.Device.Mgmt] = m
		}
	}
	if len(targets) > 0 {
		devices = slices.DeleteFunc(slices.Clone(targets), func(d device.Device) bool { return excluded[d.Mgmt] })
	}
	f := workflow.SnapshotFreshness(a.readVendor(cfg), cfg.Cache, devices, captures, dims, a.env.Now())
	for i := range f.Controllers {
		row := &f.Controllers[i]
		if m := failures[row.Device.Mgmt]; m != nil {
			row.Failure = m.Receipt.Failure
			row.Receipt.Failure = m.Receipt.Failure
		}
	}
	return captures, f, true, nil
}
