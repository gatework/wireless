package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
)

const defaultIssueLimit = 10

type healthView struct {
	focus               string
	severity, threshold assess.Severity
	detail              bool
	limit               int
}

func (a *app) healthCommand() *cobra.Command {
	var collect, all, preview bool
	var maxAge time.Duration
	var view healthView
	var severity, failOn string
	cmd := &cobra.Command{
		Use: "health", Short: shortHealth, Long: longHealth, Args: cobra.NoArgs,
		Example: healthExamples,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := view.validate(cmd, a.limit, severity, failOn); err != nil {
				return err
			}
			if err := ncli.ValidateCollection(collect || preview, maxAge); err != nil {
				return err
			}
			if collect || preview {
				if err := a.checkCollectionScope(all, false); err != nil {
					return err
				}
			} else if all {
				return fmt.Errorf("%w: %s", ncli.ErrUsage, msgHealthAll)
			}
			if preview {
				if a.live || a.snapshot != "" {
					return fmt.Errorf("%w: %s", ncli.ErrUsage, msgHealthPreviewConflict)
				}
				return a.previewHealth(cmd.Context(), maxAge)
			}
			return a.runHealth(cmd.Context(), view, collect, maxAge)
		},
	}
	f := cmd.Flags()
	ncli.CollectionFlags(f, &collect, &maxAge)
	if !a.env.linked && a.env.OperatorEnvironment == "" {
		f.BoolVar(&preview, "dry-run", false, flagHealthPreview)
		ncli.SetFlagContract(f.Lookup("dry-run"), ncli.FlagContract{Effect: "offline_read", Exclusive: []string{"live", "snapshot"}})
		ncli.SetPreviewSchema(cmd, resultSchema("collect.preview"))
		a.inspectHelp(cmd)
	}
	f.BoolVar(&all, "all", false, flagAllControllers)
	f.BoolVar(&view.detail, "detail", false, flagDetail)
	f.StringVar(&view.focus, "focus", "", flagHealthFocus)
	f.StringVar(&severity, "severity", "", flagHealthSeverity)
	f.StringVar(&failOn, "fail-on", "", flagFailOn)
	return cmd
}

// Preview the same complete plan as healthIndex, including the default of
// forcing fresh observations. No extra operation or collection is needed.
func (a *app) previewHealth(ctx context.Context, maxAge time.Duration) error {
	if !a.json {
		a.printf(msgHealthPreview)
	}
	if err := a.previewCollect(ctx, nil, 0, maxAge); err != nil {
		return err
	}
	if len(a.selected) == 0 {
		if !a.json {
			a.printf(msgHealthPreviewEmpty)
		}
		return term.WithIssue(errIncomplete, term.Issue{Code: "inventory_incomplete", Reason: "no_targets"})
	}
	if a.json {
		return nil
	}
	if maxAge > 0 {
		a.printf(msgHealthPreviewReuse)
	}
	a.printf(msgHealthPreviewNext, len(a.selected))
	return nil
}

func (v *healthView) validate(cmd *cobra.Command, limit int, severity, failOn string) error {
	v.limit = limit
	if !cmd.Flags().Changed("limit") && !v.detail {
		v.limit = defaultIssueLimit
	}
	if cmd.Flags().Changed("focus") {
		switch v.focus {
		case "ap", "redundancy", "rf", "client", "auth", "security", "evidence":
		default:
			return fmt.Errorf("%w: --focus %q", ncli.ErrUsage, v.focus)
		}
	}
	if cmd.Flags().Changed("severity") {
		value, err := assess.ParseSeverity(strings.ToLower(severity))
		if err != nil {
			return fmt.Errorf("%w: --severity %q: %w", ncli.ErrUsage, severity, err)
		}
		v.severity = value
	}
	if failOn != "" {
		value, err := assess.ParseSeverity(strings.ToLower(failOn))
		if err != nil {
			return fmt.Errorf("%w: --fail-on %q: %w", ncli.ErrUsage, failOn, err)
		}
		v.threshold = value
	}
	return nil
}

func (a *app) runHealth(ctx context.Context, v healthView, collect bool, maxAge time.Duration) error {
	ix, source, err := a.healthIndex(ctx, collect, maxAge)
	if err != nil {
		return err
	}
	in, err := a.cfg.Inspector(ctx)
	if err != nil {
		return err
	}
	var report health.Report
	if source == nil {
		tracks, trackErr := a.tracks(ctx, defaultSince, nil)
		if trackErr != nil {
			return trackErr
		}
		report, err = in.Run(ctx, ix, tracks)
	} else {
		witnesses := source.clientWitnesses()
		report, err = in.RunWitnessed(ctx, ix, witnesses)
		if err == nil {
			report.CollectionID = source.id
			err = source.record(ctx, report, in)
			if !a.json {
				ix = health.WitnessedView(ix, witnesses)
			}
		}
	}
	if err != nil {
		return err
	}
	return a.finishHealth(ctx, ix, report, v, source != nil && source.partial)
}

// The report, exit status and persisted assessment always cover the full
// selected scope. Display filters cannot imply a passing machine result.
func (a *app) finishHealth(ctx context.Context, ix *wireless.Index, report health.Report, v healthView, partial bool) error {
	stats := summarizeHealth(report)
	stats.collectionPartial = partial
	if a.json {
		if err := a.emitJSON(report); err != nil {
			return err
		}
	} else if err := a.renderHealth(ctx, ix, report, stats, v); err != nil {
		return err
	}
	if v.threshold != assess.SeverityUnset && stats.highest >= v.threshold {
		return errFindings
	}
	if len(report.Controllers) == 0 || stats.incomplete || partial {
		return errIncomplete
	}
	a.delivery.Output.ReportStatus("ok")
	return nil
}

// subjectObject renders only the path below the reporting controller.
func subjectObject(s assess.Subject) string {
	chain := s.Parts()
	var parts []string
	for _, c := range chain {
		if c.Kind == "controller" {
			continue
		}
		key := c.Key
		if w, ok := policyShort[key]; ok && c.Kind == "policy" {
			key = w
		}
		parts = append(parts, strings.TrimSpace(kindWords[c.Kind]+" "+key))
	}
	return strings.Join(parts, " › ")
}

// clip shortens s to at most n terminal columns.
func clip(s string, n int) string {
	if displayWidth(s) <= n {
		return s
	}
	var b strings.Builder
	w := 0
	for _, r := range s {
		rw := displayWidth(string(r))
		if w+rw > n-1 {
			break
		}
		b.WriteRune(r)
		w += rw
	}
	return b.String() + "…"
}
