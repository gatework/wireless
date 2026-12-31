package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
)

func (a *app) timelineCommand() *cobra.Command {
	var since time.Duration
	opts := workflow.TimelineOptions{RequireCompleteSweeps: true}
	cmd := &cobra.Command{Use: "timeline MAC", Short: shortTimeline, Example: exampleTimeline, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if a.live || a.snapshot != "" {
				return fmt.Errorf("%w: %s", ncli.ErrUsage, errTimelineSource)
			}
			mac, err := wireless.ParseMAC(args[0])
			if err != nil || mac.IsZero() || !mac.Unicast() {
				return fmt.Errorf("%w: %s", ncli.ErrUsage, errInvalidMAC)
			}
			cfg, history, expected, err := a.history(cmd.Context())
			if err != nil {
				return err
			}
			end := a.env.Now()
			report, err := opts.Replay(cmd.Context(), history, cfg.Vendor(), mac, end.Add(-since), end, cfg.Models.Roaming, expected)
			if err != nil {
				return err
			}
			a.unavailable = report.ClientSamples == 0 && len(report.Events) == 0
			if a.json {
				err = a.emitJSON(report)
			} else {
				err = a.renderTimeline(report)
			}
			switch {
			case err != nil:
				return err
			case report.Incomplete:
				return errIncomplete
			}
			return nil
		}}
	cmd.Flags().DurationVar(&since, "since", defaultSince, flagTimelineSince)
	cmd.Flags().BoolVar(&opts.IncludeAbsent, "include-absent", false, flagTimelineAbsent)
	ncli.SetCommandScope(cmd, "offline_read", "environment")
	return cmd
}

func (a *app) renderTimeline(r workflow.StationTimeline) error {
	var associations, replicas, absent, gaps int
	moves := map[roam.EventKind]int{}
	t := newTable(append(headStationTimeline, historyBatchColumn)...)
	for _, e := range r.Events {
		switch e.Kind {
		case "association":
			if e.Replica {
				replicas++
			} else {
				associations++
				moves[e.Transition]++
			}
		case "absent":
			absent++
		case "gap":
			gaps++
		}
		detail := firstNonEmpty(timelineWords[string(e.Transition)], historyReasons[e.Gap], trendWords[e.Gap], e.Gap)
		if e.Ambiguous {
			detail = msgTimelineAmbiguous
		} else if e.Replica {
			detail = msgTimelineReplica
		} else if e.Kind == "absent" && e.Gap == "" {
			detail = msgTimelineAbsent
		}
		t.add(timeCell(e.ObservedAt), e.Controller, timelineWords[e.Kind], string(e.Dimension),
			dash(e.AP), dash(e.SSID), addrCell(e.Address), addrCell(e.IPv6), intCell(e.VLAN), intCell(e.AuthorizedVLAN), dash(detail), dash(e.Collection))
	}
	a.printf(msgTimelineSummary, macCell(r.MAC), associations, replicas, moves[roam.EventRoam], moves[roam.EventInterAC], moves[roam.EventReassoc], gaps)
	a.printf(msgTimelinePeriod, timeCell(r.Start), timeCell(r.End), r.ClientSamples, len(r.MissingControllers))
	switch {
	case r.ClientSamples == 0:
		a.printf(msgTimelineNoSamples)
	case associations+replicas == 0:
		if len(r.Events) == 0 {
			a.printf(msgTimelineEmpty)
		}
		a.printf(msgTimelineNoAssociation)
	case absent > 0:
		a.printf(msgTimelineAbsence)
	}
	if r.Incomplete && r.ClientSamples > 0 {
		a.printf(msgTimelineMissing)
	}
	if replicas > 0 || moves[roam.EventInterAC] > 0 {
		a.printf(msgTimelineRole)
	}
	if len(r.Events) > 0 {
		if err := a.list(t); err != nil {
			return err
		}
	}
	if r.ClientSamples == 0 {
		a.printf(msgTimelineWindow)
	} else if since := r.End.Sub(r.Start); absent == 0 && since > 0 {
		a.printf(msgHistoryNext, a.nextCommand("timeline", macCell(r.MAC), "--since", since.String(), "--include-absent", "--json"))
	} else {
		a.printf(msgTimelineNext)
	}
	return nil
}
