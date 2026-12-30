package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	native "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"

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
	ix, err := a.decodeIndex(ctx, cfg, captures)
	if err != nil {
		return nil, err
	}
	var sources map[string]wireless.TunnelSource
	if cfg.Snapshot == "" {
		sources = a.fresh.TunnelSources()
	}
	return ix.ServiceView(sources), ctx.Err()
}

// stationPlanIndex retains the three required tables and their original
// receipts. A replay may also include configuration for time zones or a
// blacklist preview. A foreign configuration cannot support either purpose.
func (a *app) stationPlanIndex(ctx context.Context, cfg *bootstrap.Config) (*wireless.Index, error) {
	captures, err := a.selectedCaptures(ctx, cfg, workflow.StationPlanDimensions())
	if err != nil {
		return nil, err
	}
	for i, c := range captures {
		if o, ok := c.Output(h3c.CommandConfiguration); ok && o.Identity == cache.IdentityMismatch {
			captures[i].Outputs = slices.DeleteFunc(slices.Clone(c.Outputs), func(o capture.Output) bool {
				return o.Command == h3c.CommandConfiguration
			})
		}
	}
	return a.decodeIndex(ctx, cfg, captures)
}

func (a *app) decodeIndex(ctx context.Context, cfg *bootstrap.Config, captures []capture.Capture) (*wireless.Index, error) {
	ix, err := workflow.Decode(ctx, a.readVendor(cfg), captures, cfg.Parallel)
	if err != nil {
		return nil, err
	}
	a.fresh.Reconcile(ix)
	a.indexed = true
	return ix, nil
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
	for i := range fresh.Controllers {
		row := &fresh.Controllers[i]
		if row.Receipt != nil && row.Receipt.Source == cache.SourceUnavailable {
			if row.Receipt.Failure == "" {
				row.Receipt.Failure = failure.CodeIncomplete
			}
			row.Failure = row.Receipt.Failure
		}
	}
	a.fresh = &fresh
	switch {
	case len(all) == 0:
		fmt.Fprintf(a.env.Stderr, msgNoCache, term.SingleLine(cfg.CacheDir))
		if len(fresh.Controllers) > 0 {
			// Let the command render its usual empty result with the receipts.
			if a.partialRead == nil {
				a.partialRead = errIncomplete
			}
			return captures, nil
		}
		return nil, errNotFound
	case len(captures) == 0:
		fmt.Fprintf(a.env.Stderr, msgNoMatch, term.SingleLine(strings.Join(a.controllers, " ")), term.SingleLine(controllerNames(all)))
		return nil, errNotFound
	}
	if !a.json {
		a.banner(ctx, fresh, captures)
	}
	return captures, nil
}

// refresh reads a fixed snapshot or applies the cache policy to the selected targets.
func (a *app) refresh(ctx context.Context, cfg *bootstrap.Config, dims []evidence.Dimension) ([]capture.Capture, workflow.Freshness, error) {
	if cfg.Snapshot != "" && cfg.Cache.Mode == workflow.ModeLive {
		return nil, workflow.Freshness{}, fmt.Errorf("%w: live refresh conflicts with a fixed snapshot", bootstrap.ErrConfig)
	}
	targets, err := a.targets(ctx, cfg)
	if err != nil && !errors.Is(err, bootstrap.ErrNoTargets) {
		return nil, workflow.Freshness{}, err
	}
	if cfg.Snapshot != "" {
		return a.fixedEvidence(ctx, cfg, targets, dims)
	}
	if cfg.Cache.Mode != workflow.ModeOffline {
		if err := collection.ValidateTargets(ctx, targets); err != nil {
			return nil, workflow.Freshness{}, err
		}
	}
	if cfg.Cache.Mode == workflow.ModeOffline && (len(targets) > 0 || a.selected == nil && a.selector.Empty()) {
		captures, fr, known, readErr := a.storedControllers(ctx, cfg, targets, dims)
		if known || readErr != nil {
			return captures, fr, readErr
		}
	}
	ctx, finish, err := cfg.BeginRead(ctx)
	if err != nil {
		return nil, workflow.Freshness{}, err
	}
	defer finish()
	st, err := cfg.RuntimeStore(targets)
	if err != nil {
		return nil, workflow.Freshness{}, err
	}
	req := workflow.RefreshRequest{
		Targets: targets, Dimensions: dims, Vendor: a.readVendor(cfg), Cache: st,
		Policy: cfg.Cache, Workers: cfg.Parallel, Now: a.env.Now,
	}
	req.CachedOnly, err = a.cacheOnly(ctx, cfg, st)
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
				req.Events.Started = func(d device.Device) { fmt.Fprintf(a.env.Stderr, msgRefreshing, term.SingleLine(d.Label())) }
			}
		case !errors.Is(err, bootstrap.ErrCredentials):
			return nil, workflow.Freshness{}, err
		}
	}
	return workflow.Refresh(ctx, req)
}

func (a *app) cacheOnly(ctx context.Context, cfg *bootstrap.Config, st workflow.Store) ([]device.Device, error) {
	flat, ok := st.(*snapshot.Store)
	if !ok || cfg.Cache.Mode == workflow.ModeLive || native.DeviceAuthorization(ctx) != nil {
		return nil, nil
	}
	hosts, err := flat.Hosts()
	if err != nil {
		return nil, err
	}
	var extra []device.Device
	for _, host := range hosts {
		d, configured := a.known[host]
		if configured && a.selector.Match(d) || !a.selector.MayMatchAddress(host) {
			continue
		}
		if !configured {
			d, err = cachedIdentity(ctx, flat, host)
			if err != nil {
				return nil, err
			}
			a.known[host] = d
		}
		if a.selector.MayMatchKnown(d) {
			extra = append(extra, d)
		}
	}
	return extra, nil
}

// The archived device ID and view participate in DeviceKey even when the
// caller supplied no selector. An address is only a fallback for legacy data.
func cachedIdentity(ctx context.Context, flat *snapshot.Store, host netip.Addr) (device.Device, error) {
	st, ok, err := flat.Status(ctx, host)
	if err != nil {
		return device.Device{}, err
	}
	if ok && st.Receipt != nil {
		d := st.Receipt.Device
		if d.Mgmt != host || d.Platform != h3c.Platform {
			return device.Device{}, failure.New(failure.CodeDrifted, "wireless: cache identity").Because("foreign_controller")
		}
		return d, nil
	}
	return device.Device{Mgmt: host, Platform: h3c.Platform}.Normalize(), nil
}

// fixedEvidence includes selected inventory devices without readable manifest
// members in coverage. Only manifest members can contribute a capture.
func (a *app) fixedEvidence(ctx context.Context, cfg *bootstrap.Config, targets []device.Device, dims []evidence.Dimension) ([]capture.Capture, workflow.Freshness, error) {
	set := cfg.SnapshotSet
	recorded := make(map[netip.Addr]bool, len(set.Manifest.Members))
	for _, m := range set.Manifest.Members {
		recorded[m.Device.Mgmt] = m.Status == "available" || m.Status == "partial"
	}

	vendor := cfg.Vendor()
	var captures []capture.Capture
	members := make([]device.Device, 0, len(targets))
	var failures []error
	for _, d := range targets {
		if err := ctx.Err(); err != nil {
			return nil, workflow.Freshness{}, err
		}
		if recorded[d.Mgmt] {
			c, excluded, err := a.fixedCapture(ctx, set, vendor, d, dims)
			switch {
			case err != nil:
				if errors.Is(err, fs.ErrNotExist) {
					// The manifest promised a body for this member.
					err = fmt.Errorf("%w: missing recorded evidence for %s", snapshot.ErrCorrupt, d.ID)
				}
				failures = append(failures, err)
			case excluded:
				delete(a.selected, d.Mgmt)
				continue
			default:
				captures = append(captures, c)
			}
		}
		members = append(members, d)
	}
	fresh := workflow.SnapshotFreshness(a.readVendor(cfg), cfg.Cache, members, captures, dims, a.env.Now())
	return captures, fresh, errors.Join(failures...)
}

// fixedCapture resolves prompt exclusions from verified metadata before
// opening payloads. Configuration supplies identity and authentication timezones.
func (a *app) fixedCapture(ctx context.Context, set *snapshot.Set, v *h3c.Vendor, d device.Device, dims []evidence.Dimension) (c capture.Capture, excluded bool, err error) {
	if a.exclude {
		meta, err := set.ReadCommands(ctx, d.Mgmt, func(string) bool { return false })
		if err != nil {
			return c, false, err
		}
		if a.selector.Excludes(d, sysnameOf(meta.Prompt)) {
			return c, true, nil
		}
	}
	if a.station != nil {
		v = a.station.point
	}
	commands := v.CoveringCommands(v.CollectCommands(dims...))
	commands = append(commands, h3c.CommandConfiguration)
	c, err = set.ReadCommands(ctx, d.Mgmt, func(command string) bool { return slices.Contains(commands, command) })
	// Authentication can use a saved client table as context. A missing,
	// corrupt or mismatched optional command must not invalidate sessions.
	if a.joinAuth && err == nil {
		extra, readErr := set.ReadCommands(ctx, d.Mgmt, func(command string) bool { return command == h3c.CommandClients })
		if readErr == nil && !mismatchedSession(extra.Outputs) {
			c.Outputs = append(c.Outputs, extra.Outputs...)
		}
	}
	// A supplementary configuration may belong to a different session.
	// Discard it before decoding, but retain independently verified tables.
	if err == nil && !slices.Contains(dims, wireless.DimensionConfiguration) {
		c.Outputs = slices.DeleteFunc(c.Outputs, func(o capture.Output) bool {
			return o.Command == h3c.CommandConfiguration && o.Identity == cache.IdentityMismatch
		})
	}
	// Reject mismatches before deriving station-specific reads, and include
	// any supplemental commands in the final identity check.
	if err == nil && a.station != nil && !mismatchedSession(c.Outputs) {
		c, err = a.station.supplementSnapshot(ctx, set, c)
	}
	if err != nil {
		return capture.Capture{}, false, err
	}
	if mismatchedSession(c.Outputs) {
		return capture.Capture{}, false, failure.New(failure.CodeDrifted, "wireless: fixed snapshot").Because("capture_identity_mismatch")
	}
	return c, false, nil
}

func mismatchedSession(outputs []capture.Output) bool {
	return slices.ContainsFunc(outputs, func(o capture.Output) bool { return o.Identity == cache.IdentityMismatch })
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
		fmt.Fprintln(a.env.Stderr, "  "+term.SingleLine(n))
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

// checkQuery runs after domain decoding. Only the requested dimensions in
// the receipts count. A complete zero-row table is usable evidence.
func (a *app) checkQuery() {
	receipts := make([]cache.Receipt, 0, len(a.fresh.Controllers))
	for _, c := range a.fresh.Controllers {
		if c.Receipt == nil {
			receipts = append(receipts, cache.Receipt{})
			continue
		}
		receipts = append(receipts, *c.Receipt)
	}
	a.checkReceipts(receipts)
	// A cached identity conflict is a diagnostic finding. Preserve the
	// typed partial result with its negative proof and no matching facts.
	if a.unavailable && a.fresh.Mode == workflow.ModeOffline && slices.ContainsFunc(receipts, func(r cache.Receipt) bool {
		return r.IdentityConflict()
	}) {
		a.unavailable = false
	}
}

func (a *app) checkReceipts(receipts []cache.Receipt) {
	usable, complete := false, true
	for _, r := range receipts {
		complete = complete && len(r.Dimensions) > 0 && r.Failure == ""
		for _, d := range r.Dimensions {
			usable = usable || d.Status.Usable()
			complete = complete && d.Status.Complete()
		}
	}
	a.unavailable = !usable
	if !complete && a.partialRead == nil {
		a.partialRead = errIncomplete
	}
}
