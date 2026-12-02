package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/cli/cachecmd"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/job"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/netops/term"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

// statusGroups are the dimension groups status reports, in the order an
// operator thinks about them.
var statusGroups = []struct {
	label string
	dims  []evidence.Dimension
}{
	{statusClients, []evidence.Dimension{wireless.DimensionClients}},
	{statusSessions, []evidence.Dimension{wireless.DimensionDot1X, wireless.DimensionMAC}},
	{statusAPs, []evidence.Dimension{wireless.DimensionAccessPoints, wireless.DimensionBSS}},
	{statusConflicts, []evidence.Dimension{wireless.DimensionConflicts, wireless.DimensionBlocked}},
	{statusConfig, []evidence.Dimension{wireless.DimensionConfiguration}},
}

func (a *app) statusCommand() *cobra.Command {
	return &cobra.Command{
		Use: "status", Short: shortStatus, Args: cobra.NoArgs,
		RunE: a.runStatus,
	}
}

func (a *app) runStatus(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	cfg, err := a.config(ctx)
	if err != nil {
		return err
	}
	targets, err := a.targets(ctx, cfg)
	if err != nil && !errors.Is(err, bootstrap.ErrNoTargets) {
		return err
	}
	captures, status, err := a.statusCaptures(ctx, cfg, targets)
	if err != nil {
		return err
	}
	targetCount := len(targets)
	if a.fresh != nil {
		targetCount = len(a.fresh.Controllers)
	}
	var days []string
	if cfg.Snapshot == "" {
		days, err = cfg.Sightings().Days()
		if err != nil {
			return err
		}
	}
	recent, err := cfg.RecentRuns(ctx, jobClients, jobSweep)
	if err != nil {
		return err
	}
	if a.json {
		return a.statusJSON(ctx, cfg, status, captures, days, targetCount, recent)
	}
	a.printf(statusConfigLine, firstNonEmpty(cfg.Path, statusNoConfig))
	a.printf(statusLoginLine, yesNoWord(cfg.Snapshot == "" && cfg.HasCredentials(ctx)), targetCount)
	a.printf(statusCacheLine, cfg.CacheDir, cfg.Cache.Mode, shortDuration(cfg.Cache.Timeout), shortDuration(cfg.Cache.RetryAfter))
	if cfg.Snapshot != "" {
		a.printf(statusSourceLine, cfg.Snapshot)
	}
	if len(days) > 0 {
		a.printf(statusJournalLine, days[0], days[len(days)-1], len(days))
	} else {
		a.printf(statusNoJournal)
	}
	a.watchStatus(recent)
	return a.statusTable(ctx, cfg, status, captures)
}

func (a *app) statusTable(ctx context.Context, cfg *bootstrap.Config, status readStatus, captures []capture.Capture) error {
	header := []string{statusController}
	for _, g := range statusGroups {
		header = append(header, g.label)
	}
	t := newTable(append(header, statusLastRefresh)...)
	vendor := cfg.Vendor()
	for _, c := range captures {
		host := c.Host.String()
		if !a.selects(host, sysnameOf(c.Prompt)) {
			continue
		}
		row := []string{firstNonEmpty(sysnameOf(c.Prompt), host) + "(" + host + ")"}
		for _, g := range statusGroups {
			row = append(row, a.groupAge(vendor, c, g.dims, cfg.Cache))
		}
		refresh := "-"
		rs, ok, err := status(ctx, c.Host)
		if err != nil {
			return err
		}
		if ok {
			refresh = a.age(rs.LastAttempt)
			if rs.Failed() {
				refresh += "（" + term.Chinese().Text(string(rs.Failure)) + "）"
			}
		}
		t.add(append(row, refresh)...)
	}
	return t.render(a.env.Stdout)
}

type readStatus func(context.Context, netip.Addr) (cache.Status, bool, error)

func (a *app) statusCaptures(ctx context.Context, cfg *bootstrap.Config, targets []device.Device) ([]capture.Capture, readStatus, error) {
	if cfg.Snapshot != "" {
		captures, f, err := a.fixedEvidence(ctx, cfg, targets, nil)
		if err != nil {
			return nil, nil, err
		}
		a.fresh = &f
		// Runtime manifests attest command receipts. Refresh attempts belong
		// to the mutable cache and have no record in a fixed set.
		return captures, func(ctx context.Context, _ netip.Addr) (cache.Status, bool, error) {
			return cache.Status{}, false, ctx.Err()
		}, nil
	}
	st, err := cfg.RuntimeStore(targets)
	if err != nil {
		return nil, nil, err
	}
	if flat, ok := st.(*snapshot.Store); ok && !a.selector.Empty() {
		extra, err := a.cacheOnly(ctx, cfg, flat)
		if err != nil {
			return nil, nil, err
		}
		var captures []capture.Capture
		for _, d := range slices.Concat(targets, extra) {
			c, found, err := flat.Load(ctx, d.Mgmt)
			if err != nil {
				return nil, nil, err
			}
			if found {
				captures = append(captures, c)
			}
		}
		slices.SortFunc(captures, func(a, b capture.Capture) int { return a.Host.Compare(b.Host) })
		return captures, flat.Status, nil
	}
	captures, err := st.LoadAll(ctx)
	return captures, st.Status, err
}

func (a *app) statusJSON(ctx context.Context, cfg *bootstrap.Config, status readStatus, captures []capture.Capture, days []string, targetCount int, recent []job.Run) error {
	type controller struct {
		Host     string                           `json:"host"`
		Name     string                           `json:"name,omitempty"`
		Recorded map[evidence.Dimension]time.Time `json:"recorded_at"`
		Refresh  *cache.Status                    `json:"refresh,omitempty"`
	}
	controllers := make([]controller, 0, len(captures))
	vendor := cfg.Vendor()
	for _, c := range captures {
		name := sysnameOf(c.Prompt)
		if !a.selects(c.Host.String(), name) {
			continue
		}
		row := controller{Host: c.Host.String(), Name: name, Recorded: make(map[evidence.Dimension]time.Time)}
		for _, g := range statusGroups {
			for _, dim := range g.dims {
				if at, ok := workflow.RecordedAt(vendor, c, dim); ok {
					row.Recorded[dim] = at
				}
			}
		}
		rs, ok, err := status(ctx, c.Host)
		if err != nil {
			return err
		}
		if ok {
			row.Refresh = &rs
		}
		controllers = append(controllers, row)
	}
	return a.emitJSON(map[string]any{
		"settings":               cfg.Path,
		"credentials_configured": cfg.Snapshot == "" && cfg.HasCredentials(ctx),
		"targets":                targetCount,
		"cache_dir":              cfg.CacheDir,
		"mode":                   cfg.Cache.Mode,
		"timeout":                cfg.Cache.Timeout.String(),
		"retry_after":            cfg.Cache.RetryAfter.String(),
		"snapshot":               cfg.Snapshot,
		"journal_days":           days,
		"last_runs":              recent,
		"controllers":            controllers,
	})
}

// groupAge shows the oldest age among dims, marked when past its TTL.
func (a *app) groupAge(v workflow.Vendor, c capture.Capture, dims []evidence.Dimension, p workflow.Policy) string {
	var oldest time.Time
	stale := false
	for _, d := range dims {
		at, ok := workflow.RecordedAt(v, c, d)
		if !ok {
			return "-"
		}
		if oldest.IsZero() || at.Before(oldest) {
			oldest = at
		}
		ttl, ok := p.TTL[d]
		if !ok {
			ttl = p.DefaultTTL
		}
		stale = stale || a.env.Now().Sub(at) > ttl
	}
	s := a.age(oldest)
	if stale {
		s += statusStaleMark
	}
	return s
}

func (a *app) cacheCommand() *cobra.Command {
	cache := cachecmd.Command(a.resolveCacheScope)
	var all bool
	refresh := &cobra.Command{
		Use: "refresh", Short: shortCacheRefresh, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := a.loadConfig(cmd.Context(), bootstrap.Options{Current: true})
			if err != nil {
				return err
			}
			if all {
				if cfg.Cache.Mode == workflow.ModeOffline {
					return bootstrap.ErrOffline
				}
				cfg.Cache.Mode = workflow.ModeLive
			}
			captures, err := a.selectedCaptures(cmd.Context(), cfg, nil)
			if err != nil {
				return err
			}
			if a.json {
				return a.emitJSON(struct {
					Devices int `json:"devices"`
				}{len(captures)})
			}
			return nil
		},
	}
	refresh.Flags().BoolVar(&all, "all", false, flagRefreshAll)
	prune := &cobra.Command{
		Use: "prune", Short: shortCachePrune, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := a.localCacheConfig(cmd.Context())
			if err != nil {
				return err
			}
			var st interface {
				Prune(now time.Time) (int, error)
			}
			if cfg.Environment != nil {
				ds, err := a.targets(cmd.Context(), cfg)
				if err != nil {
					return err
				}
				inv, _ := device.New(ds)
				st = snapshot.NewFleet(cfg.Environment.CacheDir, inv)
			} else {
				st, err = cfg.Store()
				if err != nil {
					return err
				}
			}
			n, err := st.Prune(a.env.Now())
			if err != nil {
				return err
			}
			if a.json {
				return a.emitJSON(struct {
					Removed int `json:"removed"`
				}{n})
			}
			return term.Printf(a.env.Stdout, msgPruned, n)
		},
	}
	cache.AddCommand(refresh, prune)
	return cache
}

func yesNoWord(b bool) string {
	if b {
		return wordConfigured
	}
	return wordMissing
}

// shortDuration prints "2m" rather than "2m0s".
func shortDuration(d time.Duration) string {
	s := d.String()
	if d != 0 && d%time.Minute == 0 {
		s = strings.TrimSuffix(s, "0s")
	}
	if d != 0 && d%time.Hour == 0 {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func (a *app) localCacheConfig(ctx context.Context) (*bootstrap.Config, error) {
	if a.live {
		return nil, fmt.Errorf("%w: 环境缓存操作与 --live 冲突", bootstrap.ErrConfig)
	}
	return a.loadConfig(ctx, bootstrap.Options{Current: true, Offline: true})
}

func (a *app) cacheScope(ctx context.Context, cfg *bootstrap.Config) (cachecmd.Scope, error) {
	if cfg.Environment == nil {
		return cachecmd.Scope{}, fmt.Errorf("%w: 请使用 --environment 指定设备环境", bootstrap.ErrConfig)
	}
	targets, err := a.targets(ctx, cfg)
	if err != nil {
		return cachecmd.Scope{}, err
	}
	inv, _ := device.New(targets)
	return cachecmd.Scope{Profile: *cfg.Environment, Members: inv}, nil
}

func (a *app) resolveCacheScope(cmd *cobra.Command) (cachecmd.Scope, error) {
	cfg, err := a.localCacheConfig(cmd.Context())
	if err != nil {
		return cachecmd.Scope{}, err
	}
	return a.cacheScope(cmd.Context(), cfg)
}
func (a *app) snapshotCommand() *cobra.Command {
	cmd := cachecmd.Snapshots(a.resolveCacheScope)
	return cmd
}
