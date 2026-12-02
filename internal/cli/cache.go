package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/netops/term"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/ops"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

// index decodes the selected evidence and records coverage for all query commands.
func (a *app) index(ctx context.Context, dims ...evidence.Dimension) (*wireless.Index, error) {
	cfg, err := a.config(ctx)
	if err != nil {
		return nil, err
	}
	if len(dims) == 0 {
		dims = wireless.Dimensions()
	}
	caps, f, err := a.queryEvidence(ctx, cfg, dims)
	if err != nil {
		return nil, err
	}
	if len(caps) == 0 && len(f.Controllers) == 0 {
		if !a.selector.Empty() {
			fmt.Fprintf(a.env.Stderr, msgNoMatch, a.selector.String())
		} else {
			fmt.Fprintf(a.env.Stderr, msgNoCache, firstNonEmpty(cfg.Snapshot, cfg.CollectionDir()))
		}
		return nil, errIncomplete
	}
	ix, err := workflow.Decode(ctx, cfg.Vendor(), caps, cfg.Parallel)
	if err != nil {
		return nil, err
	}
	byHost := make(map[string]*wireless.Snapshot, len(caps))
	for _, snapshot := range ix.Snapshots() {
		byHost[snapshot.Controller.Host] = snapshot
	}
	for i := range f.Controllers {
		c := &f.Controllers[i]
		if !c.Observe(byHost[c.Host], dims) {
			a.incomplete = true
		}
	}
	a.fresh = &f
	if !a.json {
		a.banner(f, caps)
	}
	return ix, nil
}

func (a *app) queryEvidence(ctx context.Context, cfg *bootstrap.Config, dims []evidence.Dimension) ([]capture.Capture, workflow.Freshness, error) {
	if a.collectFirst {
		return a.acquire(ctx, cfg, dims, false, ops.Notify{})
	}
	saved, err := a.savedCaptures(ctx, cfg)
	if err != nil {
		return nil, workflow.Freshness{}, err
	}
	return saved.captures, workflow.Saved(saved.captures, saved.targets, saved.status, dims, cfg.Vendor(), cfg.Cache, a.env.Now()), nil
}

type savedControllers struct {
	hosts  []netip.Addr
	load   func(context.Context, netip.Addr) (capture.Capture, bool, error)
	status func(context.Context, netip.Addr) (cache.Status, bool, error)
}

// savedSource opens a named snapshot read-only. The working collection also includes
// status-only hosts that produced no successful capture.
func savedSource(cfg *bootstrap.Config, configured []device.Device) (savedControllers, error) {
	if cfg.Snapshot == "" {
		if cfg.Environment != nil {
			st := cfg.Fleet(device.Selector{})
			hosts := make([]netip.Addr, 0, len(configured))
			for _, d := range configured {
				hosts = append(hosts, d.Mgmt)
			}
			return savedControllers{hosts, st.Load, st.Status}, nil
		}
		if _, err := os.Stat(cfg.CacheDir); os.IsNotExist(err) {
			return savedControllers{}, nil
		}
		st, err := cfg.Store()
		if err != nil {
			return savedControllers{}, err
		}
		hosts, err := st.StatusHosts()
		return savedControllers{hosts, st.Load, st.Status}, err
	}
	hosts, err := snapshot.ListStatusHosts(cfg.Snapshot)
	if err != nil {
		return savedControllers{}, err
	}
	return savedControllers{hosts: hosts, status: func(ctx context.Context, host netip.Addr) (cache.Status, bool, error) {
		return snapshot.ReadStatus(ctx, cfg.Snapshot, host)
	}, load: func(ctx context.Context, host netip.Addr) (capture.Capture, bool, error) {
		dir := filepath.Join(cfg.Snapshot, host.String())
		c, err := snapshot.ReadDir(ctx, dir)
		if errors.Is(err, os.ErrNotExist) {
			// A failed-only controller has no directory. A missing file inside an
			// existing capture remains a read error.
			if _, dirErr := os.Stat(dir); errors.Is(dirErr, os.ErrNotExist) {
				return capture.Capture{}, false, nil
			}
		}
		return c, err == nil, err
	}}, nil
}

type savedSelection struct {
	captures []capture.Capture
	targets  []device.Device
	status   map[netip.Addr]cache.Status
}

// savedCaptures resolves each complete selector against one device's recorded identity,
// local inventory attributes and the sysname from its capture.
func (a *app) savedCaptures(ctx context.Context, cfg *bootstrap.Config) (savedSelection, error) {
	var selection device.Selector
	if cfg.Environment != nil {
		selection = a.selector // The environment inventory defines membership before any saved file is opened.
	}
	configured, err := cfg.LocalTargets(ctx, selection)
	if err != nil && !errors.Is(err, bootstrap.ErrNoTargets) {
		return savedSelection{}, err
	}
	src, err := savedSource(cfg, configured)
	if err != nil {
		return savedSelection{}, err
	}
	known := make(map[netip.Addr]device.Device, len(configured))
	for _, d := range configured {
		known[d.Mgmt] = d
	}
	saved := savedSelection{status: make(map[netip.Addr]cache.Status)}
	for _, host := range src.hosts {
		d, member := known[host]
		if cfg.Environment != nil && !member {
			continue
		}
		delete(known, host)
		if !a.selector.MayMatchAddress(host) {
			continue
		}
		st, hasStatus, err := src.status(ctx, host)
		if err != nil {
			return savedSelection{}, err
		}
		var archived device.Device
		if st.Receipt != nil && st.Receipt.Device.Mgmt == host {
			archived = st.Receipt.Device
		}
		d = controllerIdentity(host, d, archived)
		if !a.selector.MayMatchKnown(d, archived.Name) {
			continue
		}
		c, ok, err := src.load(ctx, host)
		if err != nil {
			return savedSelection{}, err
		}
		observedName := sysnameOf(c.Prompt)
		if !a.selector.MatchNames(d, archived.Name, observedName) {
			continue
		}
		d.Name = firstNonEmpty(d.Name, observedName)
		saved.targets = append(saved.targets, d)
		if hasStatus {
			saved.status[host] = st
		}
		if ok {
			saved.captures = append(saved.captures, c)
		}
	}
	for _, d := range configured {
		if _, remaining := known[d.Mgmt]; remaining && a.selector.Match(d) {
			saved.targets = append(saved.targets, d)
		}
	}
	return saved, nil
}

func controllerIdentity(host netip.Addr, local, archived device.Device) device.Device {
	d := archived.Clone()
	d.Mgmt = host
	d.Name = firstNonEmpty(local.Name, archived.Name)
	d.ID = firstNonEmpty(local.ID, archived.ID, host.String())
	if d.ID == host.String() && archived.ID != "" {
		d.ID = archived.ID
	}
	d.Site = firstNonEmpty(local.Site, archived.Site)
	d.Role = firstNonEmpty(local.Role, archived.Role)
	d.Model = firstNonEmpty(local.Model, archived.Model)
	d.Vendor = firstNonEmpty(local.Vendor, archived.Vendor, "H3C")
	d.Platform = firstNonEmpty(local.Platform, archived.Platform, "h3c_wireless")
	if len(local.Labels) > 0 {
		if d.Labels == nil {
			d.Labels = make(map[string]string)
		}
		maps.Copy(d.Labels, local.Labels)
	}
	return d
}

func (a *app) collectionPolicy(cfg *bootstrap.Config) workflow.Policy {
	policy := cfg.Cache
	policy.Mode = cache.ModeLive
	if a.maxAge > 0 {
		policy.Mode = cache.ModeAuto
		policy.TTL = nil
		policy.DefaultTTL = a.maxAge
	}
	policy.Backoff = 0
	return policy
}

func (a *app) acquire(ctx context.Context, cfg *bootstrap.Config, dims []evidence.Dimension, quiet bool, notify ops.Notify) ([]capture.Capture, workflow.Freshness, error) {
	targets, err := cfg.Targets(ctx, a.selector)
	if err != nil {
		return nil, workflow.Freshness{}, err
	}
	policy := a.collectionPolicy(cfg)
	st, err := cfg.RuntimeStore()
	if err != nil {
		return nil, workflow.Freshness{}, err
	}
	req := workflow.CollectRequest{Targets: targets, Dimensions: dims, Vendor: cfg.Vendor(), Cache: st, Sightings: cfg.Sightings(), Policy: policy, Workers: cfg.Parallel, Now: a.env.Now, Notify: notify}
	if cfg.HasCredentials(ctx) {
		req.Dialer, err = cfg.Dialer(ctx)
		if err != nil {
			return nil, workflow.Freshness{}, err
		}
	} else if a.maxAge == 0 {
		return nil, workflow.Freshness{}, bootstrap.ErrCredentials
	}
	if err := nbootstrap.PrepareFileLimit(ctx, min(len(targets), cfg.Parallel)); err != nil {
		return nil, workflow.Freshness{}, err
	}
	if !a.quiet && !quiet {
		p := a.batchProgress(ctx)
		defer p.Close()
		req.OnPlan = func(n int) {
			fmt.Fprintf(a.env.Stderr, "采集目标 %d 台，并发 %d\n", n, min(cfg.Parallel, n))
			p.Begin(phaseCollect, n)
		}
		req.Events = captureEvents(p)
	}
	return workflow.Collect(ctx, req)
}

func (a *app) banner(f workflow.Freshness, caps []capture.Capture) {
	var oldest time.Time
	names := map[string]string{}
	for _, c := range caps {
		names[c.Host.String()] = sysnameOf(c.Prompt)
	}
	incomplete, stale, reused := 0, 0, 0
	var notes []string
	for _, c := range f.Controllers {
		if c.Receipt != nil && c.Receipt.Source == cache.SourceReused && c.Receipt.Failure == "" {
			reused++
		}
		if !c.Oldest.IsZero() && (oldest.IsZero() || c.Oldest.Before(oldest)) {
			oldest = c.Oldest
		}
		if len(c.Stale) > 0 {
			stale++
		}
		if len(c.Missing) > 0 || c.Failure != "" {
			incomplete++
			note := firstNonEmpty(names[c.Host], c.Host) + "  " + fmt.Sprintf("缺少 %d 项", len(c.Missing))
			if c.Failure != "" {
				note += "（" + string(c.Failure) + "）"
			}
			if c.Skipped == cache.SkipNoCredentials {
				note += "（缺少采集凭据）"
			}
			notes = append(notes, note)
		}
	}
	source := "已保存快照"
	if f.CollectionRequested {
		source = "采集回执"
	}
	observed := ageUnknown
	if !oldest.IsZero() {
		observed = oldest.Local().Format(time.DateTime)
	}
	fmt.Fprintf(a.env.Stderr, "%s  控制器 %d 台  最早观测 %s  不完整 %d 台", source, len(f.Controllers), observed, incomplete)
	if reused > 0 {
		fmt.Fprintf(a.env.Stderr, "  时限内复用 %d 台", reused)
	}
	if stale > 0 {
		fmt.Fprintf(a.env.Stderr, "  过期 %d 台", stale)
	}
	fmt.Fprintln(a.env.Stderr)
	for _, n := range notes[:min(len(notes), 5)] {
		fmt.Fprintln(a.env.Stderr, "  "+term.SingleLine(n))
	}
}

// age renders how long ago t was: "刚刚", "5 分钟前", "6 天前".
func (a *app) age(t time.Time) string {
	if t.IsZero() {
		return ageUnknown
	}
	d := a.env.Now().Sub(t)
	switch {
	case d < 0:
		return ageUnknown
	case d < time.Minute:
		return ageJustNow
	case d < time.Hour:
		return fmt.Sprintf(ageMinutes, int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf(ageHours, int(d/time.Hour))
	}
	return fmt.Sprintf(ageDays, int(d/(24*time.Hour)))
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
