package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

// listBlacklist reads the static blacklist of every selected controller
// and flags entries missing on some of them: a station blocked on one
// controller can still join through another.
func (a *app) listBlacklist(ctx context.Context) error {
	cfg, err := a.loadConfig(ctx, bootstrap.Options{Query: true})
	if err != nil {
		return err
	}
	if cfg.Snapshot != "" || cfg.Cache.Mode == workflow.ModeOffline {
		return a.storedBlacklist(ctx, cfg)
	}
	targets, err := a.targets(ctx, cfg)
	if err != nil {
		return err
	}
	if err := collection.ValidateTargets(ctx, targets); err != nil {
		return err
	}
	ctx, finish, err := cfg.BeginRead(ctx)
	if err != nil {
		return err
	}
	defer finish()
	dialer, err := cfg.Dialer(ctx)
	if err != nil {
		return err
	}
	return a.blacklist(ctx, targets, dialer, cfg.Vendor())
}

func (a *app) blacklist(ctx context.Context, targets []device.Device, dialer ops.Dialer, vendor *h3c.Vendor) error {
	answered := make(map[string][]wireless.MAC, len(targets))
	for _, d := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		var entries []wireless.BlockedMAC
		opErr, closeErr := dialer.Open(ctx, d, func(ctx context.Context, s ops.Session) error {
			c, err := ops.RunProbes(ctx, s, d, []ops.ProbeStage{{Dimension: wireless.DimensionBlocked, Commands: []string{h3c.CommandStaticBlacklist}}})
			if err != nil {
				return err
			}
			o, ok := c.Answer(h3c.CommandStaticBlacklist)
			if !ok {
				return errIncomplete
			}
			entries, err = vendor.StaticBlacklist(ctx, o)
			return err
		})
		if err := errors.Join(opErr, closeErr); err != nil {
			_ = term.Printf(a.env.Stderr, msgListFailed, d.Label(), failureText(err))
			continue
		}
		macs := make([]wireless.MAC, 0, len(entries))
		for _, e := range entries {
			macs = append(macs, e.MAC)
		}
		answered[d.ID] = macs
	}
	return a.renderBlacklist(targets, answered)
}

// storedBlacklist accounts for selected controllers even when a capture or
// its configuration is missing. Device IDs match the direct readback report.
func (a *app) storedBlacklist(ctx context.Context, cfg *bootstrap.Config) error {
	dims := []evidence.Dimension{wireless.DimensionConfiguration}
	var captures []capture.Capture
	var err error
	if cfg.Snapshot != "" {
		captures, err = a.fixedBlacklistCaptures(ctx, cfg, dims)
	} else {
		captures, err = a.selectedCaptures(ctx, cfg, dims)
	}
	if err != nil && !(errors.Is(err, errNotFound) && a.fresh != nil && len(a.fresh.Controllers) > 0) {
		return err
	}
	targets := make([]device.Device, 0, len(a.fresh.Controllers))
	answered := make(map[string][]wireless.MAC, len(captures))
	ix, err := workflow.Decode(ctx, cfg.Vendor(), captures, cfg.Parallel)
	if err != nil {
		return err
	}
	for _, f := range a.fresh.Controllers {
		if err := ctx.Err(); err != nil {
			return err
		}
		d := f.Device
		targets = append(targets, d)
		if s, ok := ix.Snapshot(f.Host); ok {
			if config, ok := s.Config(); ok && s.Configuration.Status.Complete() && config.StaticBlacklist != nil {
				answered[d.ID] = config.StaticBlacklist
				continue
			}
			// The command may have succeeded while its body was malformed.
			for i, dim := range f.Receipt.Dimensions {
				if dim.Dimension == wireless.DimensionConfiguration && dim.Status.Complete() {
					f.Receipt.Dimensions[i].Status = s.Configuration.Status
				}
			}
		}
		_ = term.Printf(a.env.Stderr, msgListFailed, d.Label(), term.Chinese().Text(string(failure.CodeIncomplete)))
	}
	return a.renderBlacklist(targets, answered)
}

// Read each member against the pinned manifest. A corrupt selected member
// remains unknown while other members can still supply valid observations.
func (a *app) fixedBlacklistCaptures(ctx context.Context, cfg *bootstrap.Config, dims []evidence.Dimension) ([]capture.Capture, error) {
	targets, err := a.targets(ctx, cfg)
	if err != nil {
		return nil, err
	}
	captures, fresh, err := a.fixedEvidence(ctx, cfg, targets, dims)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(fresh.Controllers) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, bootstrap.ErrNoTargets
	}
	// A failed member has an unavailable receipt. Report the remaining
	// members and let renderBlacklist mark the result incomplete.
	a.fresh = &fresh
	if !a.json {
		a.banner(ctx, fresh, captures)
	}
	return captures, ctx.Err()
}

func (a *app) renderBlacklist(targets []device.Device, answered map[string][]wireless.MAC) error {
	on := map[wireless.MAC][]string{}
	var order []wireless.MAC
	read, unknown := []string{}, []string{}
	for _, d := range targets {
		macs, ok := answered[d.ID]
		if !ok {
			unknown = append(unknown, d.ID)
			continue
		}
		read = append(read, d.ID)
		for _, mac := range macs {
			if on[mac] == nil {
				order = append(order, mac)
			}
			on[mac] = append(on[mac], d.ID)
		}
	}
	absent := map[wireless.MAC][]string{}
	for _, mac := range order {
		absent[mac] = slices.DeleteFunc(slices.Clone(read), func(id string) bool { return slices.Contains(on[mac], id) })
	}
	if a.json {
		if err := a.emitJSON(map[string]any{"controllers": len(targets), "answered": read, "unknown": unknown, "entries": on, "absent": absent}); err != nil {
			return err
		}
	} else {
		a.printf(msgBlacklist, len(order), len(read), len(targets))
		t := newTable(headBlacklist...)
		for _, m := range order {
			state := msgConsistent
			if len(on[m]) < len(targets) {
				state = fmt.Sprintf(msgPartialBlock, len(on[m]), len(absent[m]), len(unknown))
			}
			t.add(m.H3C(), state, strings.Join(on[m], ", "))
		}
		if err := t.render(a.env.Stdout); err != nil {
			return err
		}
	}
	a.unavailable = len(read) == 0
	if len(unknown) > 0 {
		return errIncomplete
	}
	return nil
}
