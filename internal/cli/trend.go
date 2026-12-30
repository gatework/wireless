package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/trend"
)

func (a *app) trendCommand() *cobra.Command {
	var opts trend.Options
	var group string
	cmd := &cobra.Command{Use: "trend", Short: shortTrend, Args: cobra.NoArgs, Example: exampleTrend,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if a.live || a.snapshot != "" {
				return fmt.Errorf("%w: %s", ncli.ErrUsage, errTrendSource)
			}
			opts.End = a.env.Now()
			opts.GroupBy = trend.GroupBy(group)
			if opts.GroupBy != trend.BySite && opts.GroupBy != trend.BySSID && opts.GroupBy != trend.ByAP {
				return fmt.Errorf("%w: %s", ncli.ErrUsage, errTrendGroup)
			}
			return a.runTrend(cmd.Context(), opts)
		}}
	cmd.Flags().StringVar(&group, "group-by", string(trend.BySite), flagTrendGroup)
	cmd.Flags().DurationVar(&opts.Window, "since", defaultSince, flagTrendSince)
	cmd.Flags().IntVar(&opts.Top, "top", 20, flagTrendTop)
	ncli.SetCommandScope(cmd, "offline_read", "environment")
	return cmd
}

func (a *app) runTrend(ctx context.Context, opts trend.Options) error {
	cfg, h, expected, err := a.history(ctx)
	if err != nil {
		return err
	}
	opts.Sites, opts.Quality, opts.Roaming = cfg.Sites, cfg.Models.Quality, cfg.Models.Roaming
	report, err := workflow.Trend(ctx, h, cfg.Vendor(), opts, expected)
	if err != nil {
		return err
	}
	if a.json {
		err = a.emitJSON(report)
	} else {
		err = a.renderTrend(report)
	}
	if err != nil {
		return err
	}
	if report.Incomplete {
		a.unavailable = report.Current.ClientSamples+report.Previous.ClientSamples+report.Current.APSamples+report.Previous.APSamples == 0
		return errIncomplete
	}
	return nil
}

func trendValue(v *float64, suffix string) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprintf("%.1f%s", *v, suffix)
}

func trendReasons(reasons []string) string {
	var words []string
	for _, reason := range reasons {
		words = append(words, firstNonEmpty(historyReasons[reason], trendWords[reason], reason))
	}
	return strings.Join(words, "、")
}

func (a *app) trendCoverage(r trend.Report) bool {
	var measuredGroups, increased int
	for _, g := range r.Groups {
		if g.Change.Weak != nil {
			measuredGroups++
			if *g.Change.Weak > 0 {
				increased++
			}
		}
	}
	switch {
	case r.Total == 0 && r.Previous.ClientSamples+r.Previous.APSamples+r.Current.ClientSamples+r.Current.APSamples == 0:
		a.printf(msgTrendEmpty)
	case r.Total == 0:
		a.printf(msgTrendNoGroups)
	default:
		a.printf(msgTrendConclusion, len(r.Groups), r.Total, measuredGroups, increased)
		if r.Previous.ClientSamples == 0 {
			a.printf(msgTrendBaseline)
		}
	}
	for _, window := range []struct {
		name string
		c    trend.Coverage
	}{{trendPrevious, r.Previous}, {trendCurrent, r.Current}} {
		c := window.c
		a.printf(msgTrendCoverage, window.name, timeCell(c.Start), timeCell(c.End), len(c.Collections), len(c.Controllers), c.ClientSamples, c.APSamples, trendReasons(c.Reasons))
		if len(c.MissingControllers) > 0 || c.Skipped > 0 {
			a.printf(msgTrendCoverageGap, len(c.MissingControllers), c.Skipped)
		}
	}
	return increased > 0
}

func (a *app) renderTrend(r trend.Report) error {
	increased := a.trendCoverage(r)
	if r.Total == 0 {
		a.printf(msgTrendMeasure)
		return nil
	}
	table := newTable(append(headTrend, trendPreviousWeak, trendPreviousGaps)...)
	for _, g := range r.Groups {
		name := firstNonEmpty(g.Name, trendUnknown)
		if g.Controller != "" {
			name = g.Controller + "/" + name
		}
		m := g.Current
		delta := trendValue(g.Change.Weak, "")
		if g.Change.Weak != nil && *g.Change.Weak > 0 {
			delta = "+" + delta
		}
		table.add(name, optionalInt(m.Peak), optionalInt(m.P95), trendValue(m.WeakPercent, "%"), delta, optionalInt(m.P10),
			trendValue(m.BusyPercent, "%"), trendValue(m.CongestedPercent, "%"), trendValue(m.RoamRate, ""), trendReasons(m.Reasons),
			trendValue(g.Previous.WeakPercent, "%"), trendReasons(g.Previous.Reasons))
	}
	if err := table.render(a.env.Stdout); err != nil {
		return err
	}
	a.printf(msgTrendFoot, len(r.Groups), r.Total)
	if r.Incomplete {
		a.printf(msgTrendMissing)
	}
	if increased {
		a.printf(msgTrendNext)
	} else {
		a.printf(msgTrendMeasure)
	}
	return nil
}

// history applies the same offline selection to all cross-batch reads.
func (a *app) history(ctx context.Context) (*bootstrap.Config, observations.History, map[string]bool, error) {
	cfg, err := a.loadConfig(ctx, bootstrap.Options{Offline: true, Current: true})
	if err != nil {
		return nil, observations.History{}, nil, err
	}
	targets, err := a.targets(ctx, cfg)
	if err != nil && !errors.Is(err, bootstrap.ErrNoTargets) {
		return nil, observations.History{}, nil, err
	}
	if a.selected != nil && len(targets) == 0 {
		targets = []device.Device{}
	}
	path, err := a.historyPath(cfg)
	if err != nil {
		return nil, observations.History{}, nil, err
	}
	expected := make(map[string]bool, len(targets))
	for _, d := range targets {
		expected[d.ID] = true
	}
	h := observations.History{Path: path, Targets: targets, Accept: func(d device.Device, prompt string) bool {
		name := sysnameOf(prompt)
		if a.selector.Excludes(d, name) {
			delete(expected, d.ID)
			return false
		}
		return targets != nil || a.selector.MatchNames(d, name)
	}}
	return cfg, h, expected, nil
}

// historyPath resolves storage only. A query that already selected devices
// must not reload inventory just to read history.
func (a *app) historyPath(cfg *bootstrap.Config) (string, error) {
	layout := nbootstrap.Env{App: "wireless", Home: a.env.Home, Environ: nbootstrap.Environ(a.env.Environ)}
	root := layout.DatabaseTarget(layout.EnvironmentName(cfg.Environment))
	if root == "" {
		return "", nil
	}
	return environment.Path(root, layout.EnvironmentName(cfg.Environment))
}
