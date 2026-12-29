package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
)

func (a *app) timelineCommand() *cobra.Command {
	var since time.Duration
	var opts workflow.TimelineOptions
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
	if len(r.Events) == 0 {
		a.printf(msgTimelineEmpty)
		return nil
	}
	t := newTable(headStationTimeline...)
	for _, e := range r.Events {
		detail := firstNonEmpty(timelineWords[string(e.Transition)], trendWords[e.Gap], e.Gap)
		if e.Ambiguous {
			detail = msgTimelineAmbiguous
		} else if e.Kind == "absent" {
			detail = msgTimelineAbsent
		}
		t.add(timeCell(e.ObservedAt), e.Controller, timelineWords[e.Kind], string(e.Dimension),
			dash(e.AP), dash(e.SSID), addrCell(e.Address), addrCell(e.IPv6), intCell(e.VLAN), intCell(e.AuthorizedVLAN), dash(detail))
	}
	return a.list(t)
}
