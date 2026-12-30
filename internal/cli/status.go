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

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/cli/cachecmd"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/job"
	native "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"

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
	cfg, err := a.loadConfig(ctx, bootstrap.Options{Offline: true})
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
	if a.fresh != nil {
		targets = nil
		for _, row := range a.fresh.Controllers {
			targets = append(targets, row.Device)
		}
	}
	captures = a.statusMembers(captures, targets)
	targetCount := len(targets)
	days := []string{}
	recent := []job.Run{}
	// Journal days and scheduler summaries describe the entire environment.
	// They cannot be filtered to an operator's permitted device subset.
	if cfg.Snapshot == "" && native.DeviceAuthorization(ctx) == nil {
		days, err = cfg.Sightings().Days()
		if err != nil {
			return err
		}
		recent, err = cfg.RecentRuns(ctx, jobClients, jobSweep)
		if err != nil {
			return err
		}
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
	if err := a.statusTable(ctx, cfg, status, captures); err != nil {
		return err
	}
	gaps, err := a.evidenceGaps(ctx, captures)
	if err != nil {
		return err
	}
	return a.showGaps(gaps)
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
			row = append(row, a.groupAge(vendor, c, g.dims, cfg.Cache, cfg.Snapshot != ""))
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

// statusMembers includes selected controllers whose only evidence is an attempt,
// or whose first observation is still missing. It runs only in the status view.
func (a *app) statusMembers(captures []capture.Capture, targets []device.Device) []capture.Capture {
	seen := map[netip.Addr]bool{}
	for _, c := range captures {
		seen[c.Host] = true
	}
	for _, d := range targets {
		if !seen[d.Mgmt] && a.selects(d.Mgmt.String(), d.Name) {
			captures = append(captures, capture.Capture{Host: d.Mgmt})
			a.partialRead = errIncomplete
			seen[d.Mgmt] = true
		}
	}
	slices.SortFunc(captures, func(a, b capture.Capture) int { return a.Host.Compare(b.Host) })
	return captures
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
	if len(targets) == 0 && native.DeviceAuthorization(ctx) != nil {
		return nil, nil, bootstrap.ErrNoTargets
	}
	if len(targets) > 0 || a.selected == nil && a.selector.Empty() {
		captures, f, known, err := a.storedControllers(ctx, cfg, targets, nil)
		if err != nil {
			return nil, nil, err
		}
		if known {
			a.fresh = &f
			byHost := map[netip.Addr]cache.Status{}
			for _, row := range f.Controllers {
				if !row.LastAttempt.IsZero() {
					byHost[row.Device.Mgmt] = cache.Status{LastAttempt: row.LastAttempt, Failure: row.Failure, Receipt: row.Receipt}
				}
			}
			return captures, func(ctx context.Context, host netip.Addr) (cache.Status, bool, error) {
				st, ok := byHost[host]
				return st, ok, ctx.Err()
			}, nil
		}
	}
	st, err := cfg.RuntimeStore(targets)
	if err != nil {
		return nil, nil, err
	}
	if flat, ok := st.(*snapshot.Store); ok {
		return a.flatStatus(ctx, cfg, flat, targets)
	}
	captures, err := st.LoadAll(ctx)
	return captures, st.Status, err
}

func (a *app) flatStatus(ctx context.Context, cfg *bootstrap.Config, flat *snapshot.Store, targets []device.Device) ([]capture.Capture, readStatus, error) {
	devices, err := a.statusTargets(ctx, cfg, flat, targets)
	if err != nil {
		return nil, nil, err
	}
	var captures []capture.Capture
	identities := make(map[netip.Addr]string, len(devices))
	for _, d := range devices {
		key := cache.DeviceKey(d, d.Labels["view"])
		identities[d.Mgmt] = key
		c, found, err := flat.Load(ctx, d.Mgmt)
		if err != nil {
			return nil, nil, err
		}
		if found {
			if c.DeviceKey != "" && key != c.DeviceKey {
				return nil, nil, failure.New(failure.CodeDrifted, "wireless: status").Because("capture_identity_mismatch")
			}
			captures = append(captures, c)
		} else {
			captures = append(captures, capture.Capture{Host: d.Mgmt})
			a.partialRead = errIncomplete
		}
	}
	slices.SortFunc(captures, func(a, b capture.Capture) int { return a.Host.Compare(b.Host) })
	return captures, func(ctx context.Context, host netip.Addr) (cache.Status, bool, error) {
		st, ok, err := flat.Status(ctx, host)
		if ok && st.Receipt != nil && st.Receipt.DeviceKey() != identities[host] {
			return cache.Status{}, false, failure.New(failure.CodeDrifted, "wireless: status").Because("receipt_identity_mismatch")
		}
		return st, ok, err
	}, nil
}

func (a *app) statusTargets(ctx context.Context, cfg *bootstrap.Config, flat *snapshot.Store, targets []device.Device) ([]device.Device, error) {
	if native.DeviceAuthorization(ctx) != nil {
		return targets, nil
	}
	extra, err := a.cacheOnly(ctx, cfg, flat)
	if err != nil {
		return nil, err
	}
	hosts, err := flat.StatusHosts()
	if err != nil {
		return nil, err
	}
	seen := map[netip.Addr]bool{}
	for _, d := range slices.Concat(targets, extra) {
		seen[d.Mgmt] = true
	}
	for _, host := range hosts {
		_, configured := a.known[host]
		if configured || cfg.Environment != nil || seen[host] || !a.selector.MayMatchAddress(host) {
			continue
		}
		d, err := cachedIdentity(ctx, flat, host)
		if err != nil {
			return nil, err
		}
		if a.selector.MayMatchKnown(d) {
			a.known[host] = d
			extra = append(extra, d)
		}
	}

	return slices.Concat(targets, extra), nil
}

type statusReport struct {
	Sources     bootstrap.Sources  `json:"configuration_sources"`
	Settings    string             `json:"settings"`
	Credentials bool               `json:"credentials_configured"`
	Targets     int                `json:"targets"`
	CacheDir    string             `json:"cache_dir"`
	Mode        workflow.Mode      `json:"mode"`
	Timeout     string             `json:"timeout"`
	RetryAfter  string             `json:"retry_after"`
	Snapshot    string             `json:"snapshot"`
	Days        []string           `json:"journal_days"`
	Runs        []job.Run          `json:"last_runs"`
	Controllers []controllerStatus `json:"controllers"`
}

type controllerStatus struct {
	Windows  []cache.Window                   `json:"windows,omitempty"`
	Host     string                           `json:"host"`
	Name     string                           `json:"name,omitempty"`
	Recorded map[evidence.Dimension]time.Time `json:"recorded_at"`
	Refresh  *cache.Status                    `json:"refresh,omitempty"`
}

func (a *app) statusJSON(ctx context.Context, cfg *bootstrap.Config, status readStatus, captures []capture.Capture, days []string, targetCount int, recent []job.Run) error {
	controllers := make([]controllerStatus, 0, len(captures))
	policy, now, dims := cfg.Cache.Cache(), a.env.Now(), wireless.Dimensions()
	vendor := cfg.Vendor()
	for _, c := range captures {
		name := sysnameOf(c.Prompt)
		if !a.selects(c.Host.String(), name) {
			continue
		}
		row := controllerStatus{Host: c.Host.String(), Name: name, Recorded: make(map[evidence.Dimension]time.Time)}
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
			row.Refresh = cache.StatusForReport(&rs)
		}
		// Fixed snapshots attest observation times, never live refresh eligibility.
		if cfg.Snapshot == "" {
			row.Windows = make([]cache.Window, 0, len(dims))
			for _, dim := range dims {
				row.Windows = append(row.Windows, policy.Window(now, dim, row.Recorded[dim], rs))
			}
		}
		controllers = append(controllers, row)
	}
	return a.emitJSON(statusReport{
		Sources: cfg.Sources, Settings: cfg.Path,
		Credentials: cfg.Snapshot == "" && cfg.HasCredentials(ctx),
		Targets:     targetCount, CacheDir: cfg.CacheDir, Mode: cfg.Cache.Mode,
		Timeout: cfg.Cache.Timeout.String(), RetryAfter: cfg.Cache.RetryAfter.String(),
		Snapshot: cfg.Snapshot, Days: days, Runs: recent, Controllers: controllers,
	})
}

// groupAge shows the oldest age among dims, marked when past its TTL.
func (a *app) groupAge(v workflow.Vendor, c capture.Capture, dims []evidence.Dimension, p workflow.Policy, pinned bool) string {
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
		stale = stale || !pinned && a.env.Now().Sub(at) > ttl
	}
	if pinned {
		return oldest.UTC().Format(time.RFC3339)
	}
	s := a.age(oldest)
	if stale {
		s += statusStaleMark
	}
	return s
}

func (a *app) cacheCommand() *cobra.Command {
	cache := cachecmd.Command(a.resolveCacheScope)
	var flags collectionFlags
	refresh := &cobra.Command{
		Use: "refresh", Short: shortCacheRefresh, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dims, err := flags.resolve(a, cmd, false)
			if err != nil {
				return err
			}
			cfg, err := a.loadConfig(cmd.Context(), bootstrap.Options{Current: true})
			if err != nil {
				return err
			}
			if cfg.Cache.Mode == workflow.ModeOffline {
				return bootstrap.ErrOffline
			}
			return a.refreshControllers(cmd.Context(), cfg, dims, flags.parallel)
		},
	}
	flags.bind(refresh)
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

func (a *app) resolveCacheScope(cmd *cobra.Command) (cachecmd.Scope, error) {
	ctx := cmd.Context()
	cfg, err := a.localCacheConfig(ctx)
	if err != nil {
		return cachecmd.Scope{}, err
	}
	if cfg.Environment == nil {
		return cachecmd.Scope{}, fmt.Errorf("%w: 请使用 --environment 指定设备环境", bootstrap.ErrConfig)
	}
	// A new project's empty inventory is a valid coverage report. Imports,
	// filtered views and controller operations still require actual targets.
	emptyReport := cmd.Name() == "status" && cfg.EmptyInventory() && a.selector.Empty() && native.DeviceAuthorization(ctx) == nil
	targets, err := a.targets(ctx, cfg)
	if err != nil && !(emptyReport && errors.Is(err, bootstrap.ErrNoTargets)) {
		return cachecmd.Scope{}, err
	}
	inv, _ := device.New(targets)
	return cachecmd.Scope{Profile: *cfg.Environment, Members: inv}, nil
}

// refreshControllers forces one scoped attempt. The caller can pin the exact
// collection even if a later watch round updates the same controllers.
func (a *app) refreshControllers(ctx context.Context, cfg *bootstrap.Config, dims []evidence.Dimension, parallel int) error {
	policy := cfg.Cache.Cache()
	policy.Mode = cache.ModeLive
	res, err := a.collectWithPolicy(ctx, dims, parallel, a.json, 0, ops.Notify{}, "", &policy)
	a.fresh = &workflow.Freshness{Mode: workflow.ModeLive, Controllers: res.Freshness}
	return a.finishCollect(res, err, dims, false)
}
