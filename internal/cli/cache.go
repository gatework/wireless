package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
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
	"github.com/gatework/wireless/vendors/h3c"
)

// index decodes the selected controllers from the fixed snapshot or cache.
func (a *app) index(ctx context.Context, dims ...evidence.Dimension) (*wireless.Index, error) {
	cfg, err := a.loadConfig(ctx, bootstrap.Options{Query: true})
	if err != nil {
		return nil, err
	}
	captures, err := a.selectedCaptures(ctx, cfg, dims)
	if err != nil {
		return nil, err
	}
	return workflow.Decode(ctx, a.readVendor(cfg), captures, cfg.Parallel)
}

func (a *app) selectedCaptures(ctx context.Context, cfg *bootstrap.Config, dims []evidence.Dimension) ([]capture.Capture, error) {
	captures, fresh, err := a.refresh(ctx, cfg, dims)
	if err != nil {
		if cfg.Cache.Mode != workflow.ModeLive || ctx.Err() != nil || len(fresh.Controllers) == 0 {
			return nil, err
		}
		a.partialRead = err
	}
	all := captures
	// Refresh already selects live targets. Only cached controllers outside
	// the selection need removing. A failed target may have no capture.
	if cfg.Environment != nil || !a.selector.Empty() {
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
	a.fresh = &fresh
	switch {
	case len(all) == 0:
		fmt.Fprintf(a.env.Stderr, msgNoCache, cfg.CacheDir)
		if a.json && len(fresh.Controllers) > 0 {
			// Let the command render its usual empty result with the receipts.
			if a.partialRead == nil {
				a.partialRead = errIncomplete
			}
			return captures, nil
		}
		return nil, errNotFound
	case len(captures) == 0:
		fmt.Fprintf(a.env.Stderr, msgNoMatch, strings.Join(a.controllers, " "), controllerNames(all))
		return nil, errNotFound
	}
	if !a.json {
		a.banner(ctx, fresh, captures)
	}
	return captures, nil
}

// refresh reads a fixed snapshot or applies the cache policy to the selected targets.
func (a *app) refresh(ctx context.Context, cfg *bootstrap.Config, dims []evidence.Dimension) ([]capture.Capture, workflow.Freshness, error) {
	if cfg.Snapshot != "" {
		if cfg.Cache.Mode == workflow.ModeLive {
			return nil, workflow.Freshness{}, fmt.Errorf("%w: live refresh conflicts with a fixed snapshot", bootstrap.ErrConfig)
		}
		targets, err := a.targets(ctx, cfg)
		if err != nil && !errors.Is(err, bootstrap.ErrNoTargets) {
			return nil, workflow.Freshness{}, err
		}
		captures, err := a.fixedCaptures(ctx, cfg, dims)
		if err != nil {
			return nil, workflow.Freshness{}, err
		}
		return captures, workflow.SnapshotFreshness(a.readVendor(cfg), cfg.Cache, targets, captures, dims, a.env.Now()), nil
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
		Targets: targets, Dimensions: dims, Vendor: a.readVendor(cfg), Cache: st,
		Sightings: cfg.Sightings(), Policy: cfg.Cache, Workers: cfg.Parallel, Now: a.env.Now,
	}
	req.CachedOnly, err = a.cacheOnly(cfg, st)
	if err != nil {
		return nil, workflow.Freshness{}, err
	}
	if a.station != nil {
		req.Cache = stationStore{Store: st, read: a.station}
	}
	if cfg.Cache.Mode != workflow.ModeOffline {
		dialer, err := cfg.Dialer(ctx)
		switch {
		case err == nil:
			req.Dialer = dialer
			if a.station != nil {
				req.Dialer = stationDialer{Dialer: dialer, read: a.station}
			}
			if !a.json {
				req.Events.Started = func(d device.Device) { fmt.Fprintf(a.env.Stderr, msgRefreshing, d.Label()) }
			}
		case !errors.Is(err, bootstrap.ErrCredentials):
			return nil, workflow.Freshness{}, err
		}
	}
	return workflow.Refresh(ctx, req)
}

func (a *app) cacheOnly(cfg *bootstrap.Config, st workflow.Store) ([]device.Device, error) {
	var extra []device.Device
	if flat, ok := st.(*snapshot.Store); ok && cfg.Cache.Mode != workflow.ModeLive {
		hosts, err := flat.Hosts()
		if err != nil {
			return nil, err
		}
		for _, host := range hosts {
			d := device.Device{Mgmt: host, Platform: h3c.Platform}.Normalize()
			if !a.matched[host] && a.selector.MayMatchKnown(d) {
				extra = append(extra, d)
			}
		}
	}
	return extra, nil
}

// fixedCaptures resolves inventory and address selectors before opening any
// payload. Older exports without inventory names carry their names in sidecars.
func (a *app) fixedCaptures(ctx context.Context, cfg *bootstrap.Config, dims []evidence.Dimension) ([]capture.Capture, error) {
	var known map[netip.Addr]device.Device
	if cfg.Environment == nil && !a.selector.Empty() {
		known = make(map[netip.Addr]device.Device, len(cfg.Controllers))
		for _, entry := range cfg.Controllers {
			host, err := netip.ParseAddr(entry.Host)
			if err != nil {
				return nil, err
			}
			d := device.Device{Mgmt: host, Name: entry.Name, Platform: h3c.Platform}.Normalize()
			known[d.Mgmt] = d
		}
	}
	dirs, err := snapshot.List(cfg.Snapshot)
	if err != nil {
		return nil, err
	}
	var selected []capture.Capture
	for _, dir := range dirs {
		host := netip.MustParseAddr(filepath.Base(dir))
		if cfg.Environment != nil && !a.matched[host] {
			continue
		}
		d, ok := known[host]
		if !ok {
			d = device.Device{Mgmt: host, Platform: h3c.Platform}.Normalize()
		}
		if cfg.Environment == nil && !a.selector.MayMatchKnown(d) {
			continue
		}
		if cfg.Environment == nil && (!a.selector.Match(d) || a.exclude) {
			prompt, err := snapshotPrompt(ctx, dir)
			if err != nil {
				return nil, err
			}
			if !a.selector.MatchNames(d, sysnameOf(prompt)) {
				continue
			}
		}
		c, err := a.fixedCapture(ctx, cfg.Vendor(), dir, dims)
		if err != nil {
			return nil, err
		}
		selected = append(selected, c)
	}
	return selected, nil
}

// fixedCapture projects command bodies after host selection. Configuration
// also supplies controller identity and the timezone of authentication records.
func (a *app) fixedCapture(ctx context.Context, v *h3c.Vendor, dir string, dims []evidence.Dimension) (capture.Capture, error) {
	if len(dims) == 0 && a.station == nil {
		return snapshot.ReadDir(ctx, dir)
	}
	if a.station != nil {
		v = a.station.point
	}
	commands := v.CoveringCommands(v.CollectCommands(dims...))
	commands = append(commands, h3c.CommandConfiguration)
	c, err := snapshot.ReadDirSome(ctx, dir, func(command string) bool { return slices.Contains(commands, command) })
	if err != nil {
		return c, err
	}
	if c.Prompt == "" {
		prompt, err := snapshotPrompt(ctx, dir)
		if err != nil {
			return c, err
		}
		c.Prompt = prompt
	}
	if a.station == nil {
		return c, nil
	}
	return a.station.supplementSnapshot(ctx, dir, c)
}

// snapshotPrompt reads the last recorded prompt, as snapshot.ReadDir does,
// without opening any command response to resolve a historical name.
func snapshotPrompt(ctx context.Context, dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range slices.Backward(entries) {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		meta, err := snapshot.ReadSidecar(ctx, filepath.Join(dir, e.Name()))
		if err != nil {
			return "", err
		}
		if name := capture.PromptHostname(meta.PromptAfter); name != "" {
			return meta.PromptAfter, nil
		}
	}
	return "", nil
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
	case slices.ContainsFunc(f.Controllers, func(c workflow.ControllerFreshness) bool { return c.Skipped == workflow.SkipNoCredentials }):
		return bannerNoLogin
	case cfg != nil && cfg.Environment == nil && !cfg.HasCredentials(ctx):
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
