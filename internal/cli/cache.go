package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

// index loads the local cache, importing the configured offline snapshot
// and refreshing what the policy considers stale for dims, then keeps the
// controllers selected by --controller.
func (a *app) index(ctx context.Context, dims ...evidence.Dimension) (*wireless.Index, error) {
	cfg, err := a.config(ctx)
	if err != nil {
		return nil, err
	}
	captures, err := a.selectedCaptures(ctx, cfg, dims)
	if err != nil {
		return nil, err
	}
	return workflow.Decode(ctx, cfg.Vendor(), captures, cfg.Parallel)
}

func (a *app) selectedCaptures(ctx context.Context, cfg *bootstrap.Config, dims []evidence.Dimension) ([]capture.Capture, error) {
	captures, fresh, err := a.refresh(ctx, cfg, dims)
	if err != nil {
		if cfg.Cache.Mode != workflow.ModeLive || ctx.Err() != nil {
			return nil, err
		}
		a.partialRead = err
		if len(captures) == 0 {
			return nil, errIncomplete
		}
	}
	all := captures
	// Refresh already selects live targets. Only cached controllers outside
	// the selection need removing. A failed target may have no capture.
	if cfg.Environment != nil || len(a.controllers) > 0 {
		excluded := make(map[string]bool)
		captures = slices.DeleteFunc(slices.Clone(all), func(c capture.Capture) bool {
			host := c.Host.String()
			excluded[host] = !a.selects(host, sysnameOf(c.Prompt))
			return excluded[host]
		})
		fresh.Controllers = slices.DeleteFunc(fresh.Controllers, func(c workflow.ControllerFreshness) bool {
			return excluded[c.Host]
		})
	}
	switch {
	case len(all) == 0:
		fmt.Fprintf(a.env.Stderr, msgNoCache, cfg.CacheDir)
		return nil, errNotFound
	case len(captures) == 0:
		fmt.Fprintf(a.env.Stderr, msgNoMatch, strings.Join(a.controllers, " "), controllerNames(all))
		return nil, errNotFound
	}
	a.fresh = &fresh
	if !a.json {
		a.banner(ctx, fresh, captures)
	}
	return captures, nil
}

// refresh imports the offline snapshot, then brings the cache up to the
// policy. Without credentials or targets it reads the cache as it is.
func (a *app) refresh(ctx context.Context, cfg *bootstrap.Config, dims []evidence.Dimension) ([]capture.Capture, workflow.Freshness, error) {
	if cfg.Snapshot != "" {
		if cfg.Cache.Mode == workflow.ModeLive {
			return nil, workflow.Freshness{}, fmt.Errorf("%w: live refresh conflicts with a fixed snapshot", bootstrap.ErrConfig)
		}
		targets, err := a.targets(ctx, cfg)
		if err != nil && !errors.Is(err, bootstrap.ErrNoTargets) {
			return nil, workflow.Freshness{}, err
		}
		captures, err := snapshot.ReadSelected(ctx, cfg.Snapshot, a.snapshotHosts(cfg))
		if err != nil {
			return nil, workflow.Freshness{}, err
		}
		return captures, workflow.SnapshotFreshness(cfg.Vendor(), cfg.Cache, targets, captures, dims, a.env.Now()), nil
	}
	targets, err := a.targets(ctx, cfg)
	if err != nil && !errors.Is(err, bootstrap.ErrNoTargets) {
		return nil, workflow.Freshness{}, err
	}
	st, err := cfg.RuntimeStore(targets)
	if err != nil {
		return nil, workflow.Freshness{}, err
	}
	req := workflow.RefreshRequest{
		SelectedOnly: cfg.Environment != nil, Targets: targets, Dimensions: dims, Vendor: cfg.Vendor(), Cache: st,
		Sightings: cfg.Sightings(), Policy: cfg.Cache, Workers: cfg.Parallel, Now: a.env.Now,
	}
	if cfg.Cache.Mode != workflow.ModeOffline && cfg.HasCredentials(ctx) {
		if dialer, err := cfg.Dialer(ctx); err == nil {
			req.Dialer = dialer
			if !a.json {
				req.Events.Started = func(d device.Device) { fmt.Fprintf(a.env.Stderr, msgRefreshing, d.Label()) }
			}
		}
	}
	return workflow.Refresh(ctx, req)
}

// snapshotHosts filters on directory identities before opening any command output.
func (a *app) snapshotHosts(cfg *bootstrap.Config) func(netip.Addr) bool {
	if cfg.Environment != nil {
		return func(h netip.Addr) bool { return a.matched[h] }
	}
	if len(a.controllers) == 0 {
		return nil
	}
	hosts := map[netip.Addr]bool{}
	for _, value := range a.controllers {
		host, err := netip.ParseAddr(value)
		if err != nil {
			return nil
		} // A name or inventory expression may require the recorded prompt.
		hosts[host.Unmap()] = true
	}
	return func(h netip.Addr) bool { return hosts[h.Unmap()] }
}

// banner prints one line on how current the data is, and one line per
// controller whose refresh did not happen as it should.
func (a *app) banner(ctx context.Context, f workflow.Freshness, captures []capture.Capture) {
	names := map[string]string{}
	for _, c := range captures {
		names[c.Host.String()] = sysnameOf(c.Prompt)
	}
	var oldest time.Time
	stale := 0
	var notes []string
	for _, c := range f.Controllers {
		if !c.Oldest.IsZero() && (oldest.IsZero() || c.Oldest.Before(oldest)) {
			oldest = c.Oldest
		}
		if len(c.Stale) > 0 {
			stale++
		}
		name := firstNonEmpty(names[c.Host], c.Host)
		switch {
		case c.Failure != "":
			notes = append(notes, fmt.Sprintf(bannerFailed, name, c.Failure, a.age(c.Oldest)))
		case c.Skipped == workflow.SkipNotConfigured && len(c.Stale) > 0 && a.cfg.HasCredentials(ctx):
			notes = append(notes, fmt.Sprintf(bannerNotConfigured, name))
		}
	}
	line := fmt.Sprintf(bannerHead, len(f.Controllers), a.age(oldest))
	if stale > 0 {
		line += fmt.Sprintf(bannerStale, stale)
	}
	if mode := a.modeText(ctx, f); mode != "" {
		line += bannerSep + mode
	}
	fmt.Fprintln(a.env.Stderr, line)
	for _, n := range notes[:min(len(notes), maxBannerNotes)] {
		fmt.Fprintln(a.env.Stderr, "  "+n)
	}
}

// maxBannerNotes keeps the banner short on large fleets.
const maxBannerNotes = 5

func (a *app) modeText(ctx context.Context, f workflow.Freshness) string {
	cfg := a.cfg
	switch {
	case f.Mode == workflow.ModeOffline:
		return bannerOffline
	case cfg != nil && !cfg.HasCredentials(ctx):
		return bannerNoLogin
	case f.Mode == workflow.ModeLive:
		return bannerLive
	}
	return ""
}

// age renders how long ago t was: "刚刚", "5 分钟前", "6 天前".
func (a *app) age(t time.Time) string {
	if t.IsZero() {
		return ageUnknown
	}
	d := a.env.Now().Sub(t)
	switch {
	case d < time.Minute:
		return ageJustNow
	case d < time.Hour:
		return fmt.Sprintf(ageMinutes, int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf(ageHours, int(d/time.Hour))
	}
	return fmt.Sprintf(ageDays, int(d/(24*time.Hour)))
}

func controllerNames(caps []capture.Capture) string {
	names := make([]string, 0, len(caps))
	for _, c := range caps {
		names = append(names, firstNonEmpty(sysnameOf(c.Prompt), c.Host.String())+"("+c.Host.String()+")")
	}
	return strings.Join(names, " ")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
