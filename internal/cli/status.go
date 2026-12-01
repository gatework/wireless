package cli

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/cachecmd"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/job"
	"github.com/gatework/netops/ops"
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

func (a *app) collectionCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "collection", Short: "查看采集记录", GroupID: groupCache}
	cmd.AddCommand(&cobra.Command{Use: "status", Short: shortStatus, Args: cobra.NoArgs, RunE: a.runStatus})
	return cmd
}
func (a *app) runStatus(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	cfg, err := a.config(ctx)
	if err != nil {
		return err
	}
	var st ops.Snapshots
	if cfg.Snapshot == "" {
		st, err = cfg.RuntimeStore()
		if err != nil {
			return err
		}
	}
	captures, targets, err := a.savedCaptures(ctx, cfg)
	if err != nil {
		return err
	}
	days, err := cfg.SavedSightings().Days()
	if err != nil {
		return err
	}
	if cfg.Snapshot == "" {
		captures = includeUnobserved(captures, targets)
	}
	recent, err := cfg.RecentRuns(ctx, jobClients, jobSweep)
	if err != nil {
		return err
	}
	if a.json {
		return a.statusJSON(ctx, cfg, st, captures, days, len(targets), recent)
	}
	a.printf(statusConfigLine, firstNonEmpty(cfg.Path, statusNoConfig))
	a.printf(statusLoginLine, len(targets))
	a.printf(statusCacheLine, cfg.CollectionDir(), shortDuration(cfg.Cache.Timeout))
	if cfg.Snapshot != "" {
		a.printf(statusSourceLine, cfg.Snapshot)
	}
	if len(days) > 0 {
		a.printf(statusJournalLine, days[0], days[len(days)-1], len(days))
	} else {
		a.printf(statusNoJournal)
	}
	a.writeWatchStatus(recent)
	return a.writeStatusRows(ctx, cfg, st, captures)
}

func (a *app) writeStatusRows(ctx context.Context, cfg *bootstrap.Config, st ops.Snapshots, captures []capture.Capture) error {
	header := []string{statusController}
	for _, g := range statusGroups {
		header = append(header, g.label)
	}
	t := newTable(append(header, statusLastRefresh)...)
	vendor := cfg.Vendor()
	for _, c := range captures {
		host := c.Host.String()
		row := []string{firstNonEmpty(sysnameOf(c.Prompt), host) + "(" + host + ")"}
		for _, g := range statusGroups {
			row = append(row, a.groupAge(vendor, c, g.dims, cfg.Cache))
		}
		refresh := "-"
		rs, ok, err := collectionStatus(ctx, st, c.Host)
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

func (a *app) statusJSON(ctx context.Context, cfg *bootstrap.Config, st ops.Snapshots, captures []capture.Capture, days []string, targetCount int, recent []job.Run) error {
	type controller struct {
		Host     string                           `json:"host"`
		Name     string                           `json:"name,omitempty"`
		Recorded map[evidence.Dimension]time.Time `json:"recorded_at"`
		Refresh  *cache.Status                    `json:"collection,omitempty"`
	}
	controllers := make([]controller, 0, len(captures))
	vendor := cfg.Vendor()
	for _, c := range captures {
		name := sysnameOf(c.Prompt)
		row := controller{Host: c.Host.String(), Name: name, Recorded: make(map[evidence.Dimension]time.Time)}
		for _, g := range statusGroups {
			for _, dim := range g.dims {
				if at, ok := workflow.RecordedAt(vendor, c, dim); ok {
					row.Recorded[dim] = at
				}
			}
		}
		rs, ok, err := collectionStatus(ctx, st, c.Host)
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
		"credentials_configured": nil,
		"targets":                targetCount,
		"collection_dir":         cfg.CollectionDir(),
		"timeout":                cfg.Cache.Timeout.String(),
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

func (a *app) snapshotCommand(name string) *cobra.Command {
	cmd := &cobra.Command{Use: name, Short: shortCache, GroupID: groupCache}
	if name == "cache" {
		cmd.AddCommand(&cobra.Command{
			Use: "status", Short: "显示所选控制器的缓存覆盖与最近采集状态", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				cfg, err := a.config(cmd.Context())
				if err != nil {
					return err
				}
				scope, err := a.cacheScope(cmd.Context(), cfg)
				if err != nil {
					return err
				}
				return scope.Status(cmd)
			},
		})
	}
	cmd.AddCommand(a.snapshotImport(), a.snapshotPrune(), ncli.RetiredCommand("refresh", "wireless collect"))
	return cmd
}

func (a *app) cacheScope(ctx context.Context, cfg *bootstrap.Config) (cachecmd.Scope, error) {
	if cfg.Environment == nil {
		return cachecmd.Scope{}, fmt.Errorf("%w：请使用 --environment 指定设备环境", ncli.ErrUsage)
	}
	targets, err := cfg.LocalTargets(ctx, a.selector)
	if err != nil {
		return cachecmd.Scope{}, err
	}
	members, _ := device.New(targets)
	return cachecmd.Scope{Profile: *cfg.Environment, Members: members}, nil
}

func (a *app) snapshotImport() *cobra.Command {
	var dryRun bool
	imp := &cobra.Command{
		Use: "import <离线快照目录>", Short: shortCacheImport, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.config(cmd.Context())
			if err != nil {
				return err
			}
			if cfg.Environment != nil {
				scope, err := a.cacheScope(cmd.Context(), cfg)
				if err != nil {
					return err
				}
				return scope.Import(cmd, args[0], dryRun)
			}
			var r snapshot.ImportResult
			switch {
			case !a.selector.Empty():
				return fmt.Errorf("%w：按设备导入需要指定清单环境", ncli.ErrUsage)
			case dryRun:
				r, err = snapshot.PreviewImport(cmd.Context(), cfg.CacheDir, args[0])
			default:
				var st *snapshot.Store
				st, err = cfg.Store()
				if err == nil {
					r, err = st.Import(cmd.Context(), args[0])
				}
			}
			if err != nil {
				return err
			}
			if a.json {
				return a.emitJSON(r)
			}
			if dryRun {
				return term.Printf(a.env.Stdout, "读取 %d 台控制器，预计更新 %d 台，缓存目录 %s\n", r.Devices, r.Updated, cfg.CollectionDir())
			}
			return term.Printf(a.env.Stdout, msgImportResult, r.Devices, r.Updated, cfg.CollectionDir())
		},
	}
	imp.Flags().BoolVar(&dryRun, "dry-run", false, "预览将更新的设备数量，仅读取文件")
	return imp
}

func (a *app) snapshotPrune() *cobra.Command {
	return &cobra.Command{
		Use: "prune", Short: shortCachePrune, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := a.config(cmd.Context())
			if err != nil {
				return err
			}
			var n int
			if cfg.Environment != nil {
				n, err = cfg.Fleet(a.selector).Prune(a.env.Now())
			} else {
				if !a.selector.Empty() {
					return fmt.Errorf("%w：按设备清理需要指定清单环境", ncli.ErrUsage)
				}
				st, openErr := cfg.Store()
				if openErr != nil {
					return openErr
				}
				n, err = st.Prune(a.env.Now())
			}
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

func collectionStatus(ctx context.Context, st ops.Snapshots, host netip.Addr) (cache.Status, bool, error) {
	if st == nil {
		return cache.Status{}, false, nil
	}
	return st.Status(ctx, host)
}

// includeUnobserved includes configured controllers with no saved outputs so a
// failed first collection remains visible to the operator.
func includeUnobserved(caps []capture.Capture, targets []device.Device) []capture.Capture {
	seen := make(map[netip.Addr]bool, len(caps))
	for _, c := range caps {
		seen[c.Host] = true
	}
	for _, target := range targets {
		if !seen[target.Mgmt] {
			caps = append(caps, capture.Capture{Host: target.Mgmt, Prompt: target.Name})
		}
	}
	slices.SortFunc(caps, func(a, b capture.Capture) int { return a.Host.Compare(b.Host) })
	return caps
}
