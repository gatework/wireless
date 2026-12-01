package cli

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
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
	var st *snapshot.Store
	if cfg.Snapshot == "" {
		st, err = cfg.Store()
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
	a.printf(statusLoginLine, yesNoWord(cfg.HasCredentials(ctx)), len(targets))
	a.printf(statusCacheLine, cfg.CacheDir, shortDuration(cfg.Cache.Timeout))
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

func (a *app) writeStatusRows(ctx context.Context, cfg *bootstrap.Config, st *snapshot.Store, captures []capture.Capture) error {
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

func (a *app) statusJSON(ctx context.Context, cfg *bootstrap.Config, st *snapshot.Store, captures []capture.Capture, days []string, targetCount int, recent []job.Run) error {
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
		"credentials_configured": cfg.HasCredentials(ctx),
		"targets":                targetCount,
		"collection_dir":         cfg.CacheDir,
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

func (a *app) snapshotCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "snapshot", Short: shortCache, GroupID: groupCache}
	imp := &cobra.Command{
		Use: "import <离线快照目录>", Short: shortCacheImport, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.config(cmd.Context())
			if err != nil {
				return err
			}
			st, err := cfg.Store()
			if err != nil {
				return err
			}
			r, err := st.Import(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if a.json {
				return a.emitJSON(r)
			}
			return term.Printf(a.env.Stdout, msgImportResult, r.Devices, r.Updated, cfg.CacheDir)
		},
	}
	prune := &cobra.Command{
		Use: "prune", Short: shortCachePrune, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := a.config(cmd.Context())
			if err != nil {
				return err
			}
			st, err := cfg.Store()
			if err != nil {
				return err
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
	cmd.AddCommand(imp, prune)
	return cmd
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

func collectionStatus(ctx context.Context, st *snapshot.Store, host netip.Addr) (cache.Status, bool, error) {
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
