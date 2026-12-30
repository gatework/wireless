package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

func (a *app) roamCommand() *cobra.Command {
	var since time.Duration
	var top int
	cmd := &cobra.Command{
		Use: roamUse, Short: shortRoam, Args: cobra.MaximumNArgs(1),
		Example: roamExamples,
		RunE: func(cmd *cobra.Command, args []string) error {
			a.trackWindow = cmd.Flags().Changed("since")
			dims := wireless.RadioDimensions()
			if len(args) == 1 {
				q, err := wireless.ParseQuery(args[0])
				if err != nil {
					return err
				}
				ix, err := a.stationIndex(cmd.Context(), q, true, false, dims...)
				if err != nil {
					return err
				}
				return a.roamStation(cmd, ix, q, since)
			}
			ix, err := a.index(cmd.Context(), dims...)
			if err != nil {
				return err
			}
			return a.roamFleet(cmd, ix, since, top)
		},
	}
	cmd.Flags().DurationVar(&since, "since", defaultSince, flagSince)
	cmd.Flags().IntVar(&top, "top", 20, flagTop)
	return cmd
}

// stickyRow is one suspected sticky station.
type stickyRow struct {
	Controller wireless.Controller `json:"controller"`
	MAC        wireless.MAC        `json:"mac"`
	AP         string              `json:"ap"`
	RSSI       int                 `json:"rssi"`
	Sticky     roam.Sticky         `json:"sticky"`
}

func (a *app) roamFleet(cmd *cobra.Command, ix *wireless.Index, since time.Duration, top int) error {
	cfg, err := a.config(cmd.Context())
	if err != nil {
		return err
	}
	tracks, err := a.tracks(cmd.Context(), since, nil)
	if err != nil {
		return err
	}
	bouncing := slices.DeleteFunc(slices.Clone(tracks), func(t roam.Track) bool { return t.PingPong == nil })
	var sticky []stickyRow
	tunnels := ix.Tunnels()
	for _, s := range ix.Snapshots() {
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		nearby := cfg.Models.Roaming.Neighbourhood(s)
		for _, v := range ix.ClientLinks(s) {
			if tunnels.ClientReplica(v.Client) {
				continue
			}
			if st := nearby.Sticky(&v); st.Suspected {
				sticky = append(sticky, stickyRow{Controller: v.Controller, MAC: v.Client.MAC, AP: v.Client.APName, RSSI: v.Client.RSSI, Sticky: st})
			}
		}
	}
	slices.SortStableFunc(sticky, func(a, b stickyRow) int {
		return cmp.Or(cmp.Compare(b.Sticky.Confidence, a.Sticky.Confidence), cmp.Compare(a.RSSI, b.RSSI))
	})
	if a.json {
		if cmd.Flags().Changed("top") {
			bouncing = bouncing[:min(top, len(bouncing))]
			sticky = sticky[:min(top, len(sticky))]
		}
		return a.emitJSON(map[string]any{"ping_pong": bouncing, "sticky": sticky, "history": tracks != nil})
	}
	return a.renderRoamFleet(tracks, bouncing, sticky, since, top)
}

func (a *app) renderRoamFleet(tracks, bouncing []roam.Track, sticky []stickyRow, since time.Duration, top int) error {
	var gaps, sparse int
	if tracks == nil {
		a.printf(msgNoHistory)
	} else {
		a.printf(msgRoamPingPong, len(bouncing), len(tracks), durationCell(since))
		for _, tr := range tracks {
			if tr.HasGaps {
				gaps++
			}
			if tr.Insufficient {
				sparse++
			}
		}
		if gaps+sparse > 0 {
			a.printf(msgRoamFleetHistory, gaps, sparse)
		}
		t := newTable(headPingPong...)
		for _, tr := range bouncing[:min(top, len(bouncing))] {
			pp := tr.PingPong
			t.add(macCell(tr.MAC), tr.Host, strings.Join(pp.APs, "↔"), fmt.Sprint(pp.Bounces), durationCell(pp.Fastest),
				yesNo(pp.SameChannel), yesNo(pp.Edge))
		}
		if err := t.render(a.env.Stdout); err != nil {
			return err
		}
		a.printf("\n")
	}
	a.printf(msgRoamSticky, len(sticky))
	t := newTable(headSticky...)
	for _, s := range sticky[:min(top, len(sticky))] {
		t.add(macCell(s.MAC), s.Controller.Label(), s.AP, fmt.Sprint(s.RSSI), s.Sticky.Confidence.Word(), reasonsText(s.Sticky.Reasons))
	}
	if err := t.render(a.env.Stdout); err != nil {
		return err
	}
	switch {
	case len(bouncing) > 0:
		a.printf(msgRoamBounceNext)
	case len(sticky) > 0:
		a.printf(msgRoamStickyNext)
	case gaps+sparse > 0 || len(tracks) == 0:
		a.printf(msgRoamNextEvidence)
	default:
		a.printf(msgRoamFleetNext)
	}
	return nil
}

func (a *app) roamStation(cmd *cobra.Command, ix *wireless.Index, q wireless.Query, since time.Duration) error {
	// Keep each reporting controller visible for diagnosis. A handover can
	// make the MAC unsafe to infer for a change while both tracks matter.
	targets := slices.DeleteFunc(ix.Resolve(q), func(t wireless.Target) bool { return t.Hint })
	if len(targets) == 0 {
		if a.json {
			if err := a.emitJSON([]roam.Track{}); err != nil {
				return err
			}
		} else {
			a.printf(msgNotFound, q.String())
		}
		return errNotFound
	}
	views := make([]wireless.ClientView, len(targets))
	for i, t := range targets {
		if t.Ambiguous {
			targets[i].Online = ix.Controllers(t.MAC)
		}
		views[i].Client = &wireless.Client{MAC: t.MAC}
	}
	if err := a.prepareTracks(cmd.Context(), since, views); err != nil {
		return err
	}
	tracks := a.stationTracks(cmd.Context(), targets, since)
	status := a.trackStatus(tracks)
	if a.json {
		if err := a.emitJSON(tracks); err != nil {
			return err
		}
		return status
	}
	return a.renderRoamStation(q, tracks, status)
}

func (a *app) renderRoamStation(q wireless.Query, tracks []roam.Track, status error) error {
	if len(tracks) == 0 && status == nil {
		a.printf(msgRoamEmpty)
	} else if len(tracks) == 0 {
		a.printf(msgNoTrack, q.String())
	}
	if errors.Is(status, errIncomplete) {
		a.printf(msgRoamNoProof)
	}
	if a.fresh != nil {
		for _, proof := range a.fresh.Roaming {
			a.printf(msgRoamCoverage, proof.Controller, firstNonEmpty(historyReasons[proof.Status], proof.Status), proof.Records)
		}
	}
	for _, tr := range tracks {
		if err := a.renderRoamTrack(tr); err != nil {
			return err
		}
	}
	if len(tracks) == 0 || errors.Is(status, errIncomplete) {
		a.printf(msgRoamCheck)
	}
	return status
}

func (a *app) renderRoamTrack(tr roam.Track) error {
	moves := map[roam.EventKind]int{}
	t := newTable(headTimeline...)
	for _, e := range tr.Events {
		moves[e.Kind]++
		t.add(timeCell(e.At), eventWords[e.Kind], e.From.Host+"/"+e.From.AP, e.To.Host+"/"+e.To.AP,
			fmt.Sprintf("%s→%s", intCell(e.From.Channel), intCell(e.To.Channel)), fmt.Sprintf("%s→%s", intCell(e.From.RSSI), intCell(e.To.RSSI)))
	}
	a.printf(msgTrackTitle, tr.MAC.H3C(), tr.Sightings, durationCell(tr.Span), len(tr.Events))
	a.printf(msgRoamStation, moves[roam.EventRoam], moves[roam.EventInterAC], moves[roam.EventReassoc])
	if tr.ReportedBy != "" {
		a.printf(msgRoamReported, tr.ReportedBy)
	} else {
		a.printf(msgRoamLocal)
	}
	if pp := tr.PingPong; pp != nil {
		a.printf(msgTrackPingPong, strings.Join(pp.APs, "↔"), pp.Bounces, durationCell(pp.Fastest))
	}
	if tr.HasGaps {
		a.printf(msgRoamGap)
	}
	if tr.Insufficient {
		a.printf(msgRoamSparse)
	}
	if moves[roam.EventInterAC] > 0 {
		a.printf(msgRoamRoles)
	}
	if len(tr.Events) == 0 {
		a.printf(msgRoamNoMoves)
	} else if err := t.render(a.env.Stdout); err != nil {
		return err
	}
	switch {
	case tr.HasGaps || tr.Insufficient || len(tr.Events) == 0:
		a.printf(msgRoamNextEvidence)
	case tr.PingPong != nil:
		a.printf(msgRoamBounceNext)
	default:
		a.printf(msgRoamNext)
	}
	return nil
}

func (a *app) stationTracks(ctx context.Context, targets []wireless.Target, since time.Duration) []roam.Track {
	tracks := []roam.Track{}
	for _, tg := range targets {
		controllers := tg.Online
		if len(controllers) == 0 {
			controllers = []wireless.Controller{{}}
		}
		journalSeen := false
		for _, controller := range controllers {
			v := &wireless.ClientView{Client: &wireless.Client{MAC: tg.MAC}, Controller: controller}
			t := a.trackOf(ctx, v, since)
			if t == nil {
				continue
			}
			// The sightings journal already spans every controller for this MAC.
			if t.ReportedBy == "" && journalSeen {
				continue
			}
			journalSeen = journalSeen || t.ReportedBy == ""
			tracks = append(tracks, *t)
		}
	}
	return tracks
}

func (a *app) trackStatus(tracks []roam.Track) error {
	if a.fresh != nil {
		for _, proof := range a.fresh.Roaming {
			if proof.Status != "complete" {
				return errIncomplete
			}
		}
		for _, c := range a.fresh.Controllers {
			if c.Failure != "" || c.Receipt != nil && c.Receipt.Source == cache.SourceUnavailable {
				return errIncomplete
			}
		}
		if len(a.fresh.Roaming) > 0 {
			return nil
		}
	}
	if len(tracks) == 0 {
		return errNotFound
	}
	return nil
}

func reasonsText(reasons []roam.Reason) string {
	words := make([]string, 0, len(reasons))
	for _, r := range reasons {
		words = append(words, r.Word())
	}
	return strings.Join(words, "；")
}

func yesNo(b bool) string {
	if b {
		return wordYes
	}
	return "-"
}
