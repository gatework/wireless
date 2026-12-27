package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"time"

	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/observation"
)

func (a *app) publishCollection(ctx context.Context, layout nbootstrap.Env, cfg *bootstrap.Config, c environment.Collection, spool *environment.CaptureSpool, res *workflow.Collected) error {
	if layout.DatabaseTarget(layout.EnvironmentName(cfg.Environment)) == "" || len(res.Receipts) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	c.Finished = a.env.Now()
	err := environment.PublishStream(ctx, layout.DatabaseTarget(layout.EnvironmentName(cfg.Environment)), layout.EnvironmentName(cfg.Environment), c, func(yield func(environment.Member, error) bool) {
		for m, err := range spool.Members(ctx, res.Receipts, nil) {
			if err == nil {
				err = projectMember(ctx, c.ID, &m)
			}
			if !yield(m, err) || err != nil {
				return
			}
		}
	})
	if err == nil {
		res.CollectionID = c.ID
		for i := range res.Freshness {
			res.Freshness[i].PublishedAt = c.Finished
		}
	}
	return err
}

func projectMember(ctx context.Context, id string, m *environment.Member) error {
	c := m.Capture
	c.Host = m.Device.Mgmt
	p, clients, err := observation.ProjectClients(ctx, c)
	if err != nil {
		return err
	}
	wirelessLocations(id, m, clients)
	m.Projection, err = json.Marshal(p)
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
		for _, ip := range []netip.Addr{wireless.AssociationAddress(client.IPv4, 32), wireless.AssociationAddress(client.IPv6, 128)} {
			if ip.IsValid() {
				loc.Subject = ip.Unmap().String()
				m.Locations = append(m.Locations, loc)
			}
		}
	}
}

func (a *app) storedControllers(ctx context.Context, cfg *bootstrap.Config, targets []device.Device, dims []evidence.Dimension) ([]capture.Capture, workflow.Freshness, bool, error) {
	layout := nbootstrap.Env{App: "wireless", Home: a.env.Home, Environ: nbootstrap.Environ(a.env.Environ)}
	if layout.DatabaseTarget(layout.EnvironmentName(cfg.Environment)) == "" {
		return nil, workflow.Freshness{}, false, nil
	}
	path, err := environment.Path(layout.DatabaseTarget(layout.EnvironmentName(cfg.Environment)), layout.EnvironmentName(cfg.Environment))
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
	latest := map[netip.Addr]*observations.Latest{}
	for i := range members {
		m := &members[i]
		if a.exclude && a.selector.Excludes(m.Device, sysnameOf(m.Capture.Prompt)) {
			excluded[m.Device.Mgmt] = true
			delete(a.selected, m.Device.Mgmt)
			continue
		}
		// Standalone replay can see a replacement controller or a different
		// view at the same address. The domain index is address-based, so
		// require inventory selection before constructing ambiguous rows.
		if prev := latest[m.Device.Mgmt]; prev != nil && prev.Receipt.DeviceKey() != m.Receipt.DeviceKey() {
			return nil, workflow.Freshness{}, true, failure.New(failure.CodeDrifted, "wireless: select an inventory identity for replay").Because("ambiguous_controller")
		}
		latest[m.Device.Mgmt] = m
		devices = append(devices, m.Device)
	}
	for i := range members {
		m := &members[i]
		if excluded[m.Device.Mgmt] {
			continue
		}
		if !m.Capture.Empty() {
			if a.station != nil {
				a.station.inspect(ctx, m.Capture)
			}
			captures = append(captures, m.Capture)
		}
	}
	if len(targets) > 0 {
		devices = slices.DeleteFunc(slices.Clone(targets), func(d device.Device) bool { return excluded[d.Mgmt] })
	}
	f := workflow.SnapshotFreshness(a.readVendor(cfg), cfg.Cache, devices, captures, dims, a.env.Now())
	for i := range f.Controllers {
		row := &f.Controllers[i]
		if m := latest[row.Device.Mgmt]; m != nil {
			row.LastAttempt, row.PublishedAt = m.LastAttempt, m.PublishedAt
			row.Receipt.LastAttempt = m.LastAttempt
			if m.Receipt.Failure == "" {
				continue
			}
			row.Failure = m.Receipt.Failure
			row.Receipt.Failure = m.Receipt.Failure
		}
	}
	return captures, f, true, nil
}
