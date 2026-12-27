package bootstrap

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"sync"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

// CheckStationScope revalidates every reviewed device before opening the first
// session. An archived capture alone does not establish current membership.
func (c *Config) CheckStationScope(ctx context.Context, review *StationReview, allow func(string, device.Device) bool) error {
	if c.bound && c.Environment == nil {
		return errInventory
	}
	name := ""
	if c.Environment != nil {
		name = c.Environment.Name
	}
	if review.Selection.Environment != name {
		return fmt.Errorf("%w: plan environment %q", action.ErrInvalid, review.Selection.Environment)
	}
	local := c.members
	if local == nil {
		local, _ = device.New(c.Controllers)
	}
	dynamic := make(map[string]bool, len(review.Selection.Dynamic))
	for _, host := range review.Selection.Dynamic {
		dynamic[host] = true
	}
	var discovered *device.Inventory
	checked := map[netip.Addr]device.Device{}
	for _, p := range review.Plans {
		d := p.Target()
		if prev, ok := checked[d.Mgmt]; ok {
			if !sameController(prev, d) {
				return changedController(d)
			}
			continue
		}
		current, present := local.ByAddr(d.Mgmt)
		if dynamic[d.Mgmt.String()] {
			if present || c.Environment != nil || c.netdisco == nil {
				return changedController(d)
			}
			if discovered == nil {
				inv, err := c.currentNetdisco(ctx)
				if err != nil {
					return err
				}
				discovered = inv
			}
			current, present = discovered.ByAddr(d.Mgmt)
		}
		if err := authorizeController(current, d, present, allow); err != nil {
			return err
		}
		checked[d.Mgmt] = current
	}
	return ctx.Err()
}

func authorizeController(current, reviewed device.Device, present bool, allow func(string, device.Device) bool) error {
	if !present {
		return changedController(reviewed)
	}
	if allow != nil && !allow("wireless", current) {
		return ErrNoTargets
	}
	if !sameController(current, reviewed) {
		return changedController(reviewed)
	}
	return nil
}

func changedController(d device.Device) error {
	return fmt.Errorf("%w: current controller identity not confirmed at %s", action.ErrInvalid, d.Mgmt)
}

func sameController(current, reviewed device.Device) bool {
	return current.Platform == h3c.Platform && reviewed.Platform == current.Platform &&
		current.ID == reviewed.ID && current.Mgmt == reviewed.Mgmt && current.Name == reviewed.Name &&
		current.Model == reviewed.Model && current.Vendor == reviewed.Vendor &&
		current.Site == reviewed.Site && current.Role == reviewed.Role &&
		maps.Equal(current.Labels, reviewed.Labels)
}

func (c *Config) currentNetdisco(ctx context.Context) (*device.Inventory, error) {
	if c.Cache.Mode == workflow.ModeOffline || c.netdisco.CacheMode == string(inventory.CacheOnly) {
		return nil, fmt.Errorf("%w: a live Netdisco inventory is required for station changes", action.ErrInvalid)
	}
	src := c.netdiscoSource()
	// CacheRefresh alone can return stale entries on fetch failure.
	src.Config.CacheDirectory = ""
	src.Config.CacheMode = string(inventory.CacheRefresh)
	inv, reports, validation, err := inventory.Load(ctx, src)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: refresh change inventory: %w", err)
	}
	if len(reports) != 1 || reports[0].Stale || len(validation.Rejected) != 0 {
		return nil, fmt.Errorf("%w: ambiguous or stale Netdisco inventory", action.ErrInvalid)
	}
	return inv, nil
}

// Serialize live grant checks across concurrent controller sessions.
// Dispatch rechecks the grant before dialing, reading, writing and saving.
func stationAuthorization(ctx context.Context) func(device.Device) error {
	allow := operator.DeviceAuthorization(ctx)
	if allow == nil {
		return nil
	}
	var mu sync.Mutex
	return func(d device.Device) error {
		mu.Lock()
		defer mu.Unlock()
		if !allow("wireless", d) {
			return ops.ErrUnauthorized
		}
		return nil
	}
}

// StationAllowed checks the live inventory and refuses policy changes between
// review and dispatch. Dynamic controllers must be corroborated by Netdisco.
func (c *Config) StationAllowed(ctx context.Context, review *StationReview, d device.Device) bool {
	current := c.stationConfig(ctx, review, d)
	return current != nil && reflect.DeepEqual(c.StationPolicy, current.StationPolicy)
}

// StationReadAllowed rechecks the same membership and identity as a write.
// Changes to the write policy must not prevent investigation of a prior action.
func (c *Config) StationReadAllowed(ctx context.Context, review *StationReview, d device.Device) bool {
	return c.stationConfig(ctx, review, d) != nil
}

func (c *Config) stationConfig(ctx context.Context, review *StationReview, d device.Device) *Config {
	opts := c.source
	opts.Offline = len(review.Selection.Dynamic) == 0
	current, err := Load(ctx, opts)
	if err != nil {
		return nil
	}
	for _, p := range review.Plans {
		if sameController(d, p.Target()) {
			one := *review
			one.Plans = []*change.Plan[action.State]{p}
			if current.CheckStationScope(ctx, &one, nil) == nil {
				return current
			}
			break
		}
	}
	return nil
}
