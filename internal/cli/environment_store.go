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
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
	wire "github.com/gatework/netparse/observation"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/configindex"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/observation"
	"github.com/gatework/wireless/roam"
)

func (a *app) publishCollection(ctx context.Context, layout nbootstrap.Env, cfg *bootstrap.Config, c environment.Collection, spool *environment.CaptureSpool, res *workflow.Collected) error {
	if layout.DatabaseTarget(layout.EnvironmentName(cfg.Environment)) == "" || len(res.Receipts) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	c.Finished = a.env.Now()
	err := environment.PublishStream(bootstrap.VersionContext(ctx), layout.DatabaseTarget(layout.EnvironmentName(cfg.Environment)), layout.EnvironmentName(cfg.Environment), c, func(yield func(environment.Member, error) bool) {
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
	// Preserve the failed receipt and raw replies for audit. They cannot
	// supply endpoint bindings or AP facts for this controller.
	if controller.ReceiptFailure(m.Receipt) != "" {
		c.Outputs = nil
	}
	p, clients, err := observation.ProjectClients(ctx, c)
	if err != nil {
		return err
	}
	if err := wirelessLocations(ctx, id, m, clients, p.Snapshot.Bindings); err != nil {
		return err
	}
	m.Projection, err = json.Marshal(p)
	if err != nil {
		return err
	}
	return configindex.Attach(ctx, m)
}

// Use the same AP identity and address checks as the endpoint projection.
// A reused or incomplete table cannot publish a fresh location claim.
func wirelessLocations(ctx context.Context, id string, m *environment.Member, clients evidence.Observation[wireless.Client], bindings []wire.Binding) error {
	if !clients.Status.Complete() || len(bindings) == 0 {
		return nil
	}
	ref := observations.DecodedSource(m, id, clients)
	if ref == "" {
		return nil
	}
	loc := environment.Location{DeviceKey: m.Receipt.DeviceKey(), ObservationID: ref, Kind: "wireless_association", ObservedAt: clients.ObservedAt}
	var previousMAC string
	for _, b := range bindings {
		if err := ctx.Err(); err != nil {
			return err
		}
		if b.AP == "" {
			continue
		}
		// IPv4 and IPv6 bindings of one station share a MAC location.
		if b.MAC != previousMAC || loc.Location != b.AP {
			loc.Location, loc.Subject = b.AP, b.MAC
			m.Locations = append(m.Locations, loc)
			previousMAC = b.MAC
		}
		if b.IP.IsValid() {
			loc.Subject = b.IP.String()
			m.Locations = append(m.Locations, loc)
		}
	}
	return nil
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
	requested := wireless.ReplayDimensions(dims)
	if a.joinAuth {
		requested = append(requested, wireless.DimensionClients)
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
	addDimensionEvidence(&f, latest, dims)
	return captures, f, true, nil
}

func addDimensionEvidence(f *workflow.Freshness, latest map[netip.Addr]*observations.Latest, dims []evidence.Dimension) {
	for i := range f.Controllers {
		row := &f.Controllers[i]
		if m := latest[row.Device.Mgmt]; m != nil {
			row.LastAttempt, row.PublishedAt = m.LastAttempt, m.PublishedAt
			row.Receipt.LastAttempt = m.LastAttempt
			for _, state := range m.States {
				if len(dims) > 0 && !slices.Contains(dims, state.Dimension) {
					continue
				}
				row.Evidence = append(row.Evidence, workflow.DimensionEvidence{
					Dimension: state.Dimension, AttemptID: state.AttemptID, AttemptAt: state.AttemptAt,
					Status: state.Status, Source: state.Source, ObservedSource: state.ObservedSource,
					CollectionID: state.CollectionID, ObservedAt: state.ObservedAt,
					Fallback: state.Fallback || state.Source == cache.SourceFallback,
				})
			}
			if code := m.FailureFor(dims); code != "" {
				row.Failure = code
				row.Receipt.Failure = code
			}
		}
	}

}

// projectSightings is only a compatibility projection. Mobility and trends
// use immutable members, including empty tables and failed observations.
func projectSightings(ctx context.Context, cfg *bootstrap.Config, spool *environment.CaptureSpool, res workflow.Collected) error {
	journal := cfg.Sightings()
	vendor := cfg.Vendor()
	for _, r := range res.Receipts {
		if err := ctx.Err(); err != nil {
			return err
		}
		i := slices.IndexFunc(r.Dimensions, func(d cache.DimensionReceipt) bool {
			return d.Dimension == wireless.DimensionClients && d.Source == cache.SourceCollected && d.Status.Usable()
		})
		if i < 0 || controller.ReceiptFailure(r) != "" {
			continue
		}
		for m, err := range spool.Members(ctx, []cache.Receipt{r}, nil) {
			if err != nil {
				return err
			}
			// Publication already verified the member. The compatibility journal
			// needs only its client table, not the AP, policy or auth inventory.
			snap := wireless.Snapshot{Controller: wireless.Controller{Host: m.Device.Mgmt.String()},
				CollectedAt: m.Capture.RecordedAt(), Clients: vendor.Clients(ctx, m.Capture)}
			if err := ctx.Err(); err != nil {
				return err
			}
			obs := roam.Observe(&snap)
			key, incomplete := r.DeviceKey(), !r.Dimensions[i].Status.Complete()
			for j := range obs {
				obs[j].Collection = res.CollectionID
				obs[j].DeviceKey = key
				obs[j].Incomplete = obs[j].Incomplete || incomplete
			}
			if err := journal.Append(ctx, obs); err != nil {
				return err
			}
		}
	}
	return nil
}
