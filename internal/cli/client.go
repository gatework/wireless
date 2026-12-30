package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
	"github.com/gatework/wireless/quality"
)

// clientReport is the JSON form of one station panel.
type clientReport struct {
	View      wireless.ClientView `json:"view"`
	AP        string              `json:"ap"`
	Diagnosis diagnose.Report     `json:"diagnosis"`
}

func (a *app) clientCommand() *cobra.Command {
	var since time.Duration
	var symptom string
	cmd := &cobra.Command{
		Use: "client <MAC|IP|账号>", Short: shortClient, Args: cobra.ExactArgs(1),
		Example: exampleClient,
		RunE: func(cmd *cobra.Command, args []string) error {
			focus := diagnose.Symptom(symptom)
			if !focus.Valid() {
				return ncli.WithIssue(fmt.Errorf("%w: %s", ncli.ErrUsage, errClientSymptom), "symptom", "invalid_value")
			}
			a.trackWindow = cmd.Flags().Changed("since")
			q, err := wireless.ParseQuery(args[0])
			if err != nil {
				return err
			}
			ix, err := a.stationIndex(cmd.Context(), q, true, true, wireless.StationDimensions()...)
			if err != nil {
				return err
			}
			return a.clientMatches(cmd.Context(), ix, q, ix.Find(q), since, focus)
		},
	}
	cmd.Flags().DurationVar(&since, "since", defaultSince, flagSince)
	cmd.Flags().StringVar(&symptom, "symptom", string(diagnose.SymptomAuto), flagClientSymptom)
	return cmd
}

// The bare shortcut shares the human-readable client panel only for a
// unique match. Its established JSON format belongs to the lookup command.
func (a *app) lookupMatches(ctx context.Context, ix *wireless.Index, q wireless.Query, r wireless.Result) error {
	if a.json {
		return a.writeMatches(ix, q, r)
	}
	if len(r.APs) > 0 {
		a.lookupScope(ix)
		if len(r.Clients) > 0 {
			a.printf(msgLookupMixed)
		} else if len(r.APs) == 1 && len(r.Sessions)+len(r.Blocked)+len(r.Conflicts) == 0 {
			if err := a.lookupAP(ctx, ix, q); err != nil {
				return err
			}
		}
		return a.writeMatches(ix, q, r)
	}
	return a.clientMatches(ctx, ix, q, r, defaultSince, diagnose.SymptomAuto)
}

func (a *app) clientMatches(ctx context.Context, ix *wireless.Index, q wireless.Query, r wireless.Result, since time.Duration, focus diagnose.Symptom) error {
	a.lookupScope(ix)
	if len(r.Clients) == 0 {
		return a.noClient(ix, q, r, since)
	}
	if len(r.Clients) > 1 && !a.json {
		a.printf(msgClientMany, len(r.Clients))
		var flags []string
		if focus != diagnose.SymptomAuto {
			flags = append(flags, "--symptom", string(focus))
		}
		if a.trackWindow {
			flags = append(flags, "--since", since.String())
		}
		return a.writeMatches(ix, q, r, flags...)
	}
	return a.showClients(ctx, ix, r.Clients, since, focus)
}

// showClients diagnoses and renders client panels.
func (a *app) showClients(ctx context.Context, ix *wireless.Index, views []wireless.ClientView, since time.Duration, focus diagnose.Symptom) error {
	cfg, err := a.config(ctx)
	if err != nil {
		return err
	}
	d, err := cfg.Diagnoser()
	if err != nil {
		return err
	}
	if err := a.prepareTracks(ctx, since, views); err != nil {
		return err
	}
	reports := make([]clientReport, 0, len(views))
	for i := range views {
		v := &views[i]
		reports = append(reports, clientReport{View: *v, AP: v.Client.APName, Diagnosis: d.Client(ix, v, a.trackOf(ctx, v, since))})
	}
	if a.json {
		return a.emitJSON(reports)
	}
	rep := &reports[0]
	rep.Diagnosis.Findings = focus.Prioritize(rep.Diagnosis.Findings)
	comparison, known := d.CompareRadio(ix, &rep.View)
	var at time.Time
	if snap, ok := ix.ClientSnapshot(rep.View.Client); ok {
		at = snap.Clients.ObservedAt
		if snap.Station != nil {
			at = snap.Station.ObservedAt
		}
	}
	a.renderBrief(rep, focus, at)
	a.renderPeers(comparison, known)
	a.clientNext(rep, focus, since)
	a.renderClient(&rep.View, rep.Diagnosis)
	return nil
}

// noClient explains a query that matched no associated station: show
// what did match, such as a stale authentication session.
func (a *app) noClient(ix *wireless.Index, q wireless.Query, r wireless.Result, since time.Duration) error {
	if a.json {
		if r.Empty() {
			return a.emitJSON([]clientReport{})
		}
		return a.writeMatches(ix, q, r)
	}
	a.printf(msgClientMissing)
	if len(r.Sessions) > 0 || len(r.Conflicts) > 0 || len(r.Blocked) > 0 {
		a.printf(msgClientOtherEvidence, len(r.Sessions), len(r.Conflicts), len(r.Blocked))
	}
	if mac, ok := q.MAC(); ok && !mac.IsZero() && mac.Unicast() && a.fixedSnapshot() == "" {
		a.printf(msgClientNext, nextHistory, a.nextCommand("timeline", mac.H3C(), "--since", since.String()))
	} else {
		a.printf(msgClientNeedIdentity)
	}
	return a.writeMatches(ix, q, r)
}

func (a *app) renderBrief(rep *clientReport, focus diagnose.Symptom, at time.Time) {
	v, r := &rep.View, rep.Diagnosis
	c := v.Client
	a.printf(msgClientTitle, c.MAC.H3C(), v.Controller.Label())
	label, conclusion := labelPending, msgClientNoLead
	if len(r.Findings) > 0 && focus.Relevant(r.Findings[0]) {
		f := r.Findings[0]
		label, conclusion = clientBasis(f.Code), clientFinding(r, f)
	}
	pending := clientPending[focus]
	if (focus == diagnose.SymptomRoam || focus == diagnose.SymptomDisconnect) &&
		(r.Track == nil || r.Track.Insufficient || r.Track.Sightings < 2) {
		if conclusion == msgClientNoLead {
			conclusion = msgClientNoTrack
		} else {
			pending = msgClientNoTrack
		}
	} else if r.Track != nil && r.Track.HasGaps {
		pending += msgClientTrackGap
	}
	if slices.ContainsFunc(r.Findings, func(f diagnose.Finding) bool { return f.Code == diagnose.CodeEvidencePartial }) {
		pending += msgClientPartial
	}
	a.printf(msgClientPriority, clientSymptoms[focus], label, conclusion)
	a.printf(msgClientConfirmed, timeCell(at), dash(c.APName), intCell(c.RadioID), rssiCell(c.RSSI), clientUsage(r.Signal))
	a.printf(msgClientInference, verdict(r))
	a.printf(msgClientPending, pending)
}

func (a *app) renderPeers(r diagnose.RadioComparison, known bool) {
	if !known {
		a.printf(msgClientNoPeers)
		return
	}
	busy := ""
	switch {
	case !r.UsageKnown:
		busy = msgClientUsageMissing
	case r.Busy:
		busy = msgClientBusy
	}
	peers := msgClientNoScores
	if r.Clients == 1 {
		peers = msgClientOnly
	} else if r.Scored > 0 {
		peers = fmt.Sprintf(msgClientPeerScores, r.Clients-1, r.Scored, r.MeanQuality, r.Weak, r.Scored, r.WeakBelow)
	}
	a.printf(msgClientImpact, r.Clients, busy, peers)
}

func (a *app) clientNext(rep *clientReport, focus diagnose.Symptom, since time.Duration) {
	c := rep.View.Client
	if focus == diagnose.SymptomAuto && len(rep.Diagnosis.Findings) > 0 && focus.Relevant(rep.Diagnosis.Findings[0]) {
		switch rep.Diagnosis.Findings[0].Layer {
		case diagnose.LayerAuth, diagnose.LayerControl:
			focus = diagnose.SymptomConnect
		case diagnose.LayerAddress:
			focus = diagnose.SymptomAddress
		case diagnose.LayerAssociation:
			focus = diagnose.SymptomRoam
		case diagnose.LayerRadio, diagnose.LayerAP:
			focus = diagnose.SymptomSlow
		}
	}
	mac := c.MAC.H3C()
	switch {
	case focus == diagnose.SymptomRoam || focus == diagnose.SymptomDisconnect:
		cmd := "roam"
		if a.fixedSnapshot() == "" && focus == diagnose.SymptomDisconnect {
			cmd = "timeline"
		}
		args := []string{cmd, mac}
		if a.trackWindow {
			args = append(args, "--since", since.String())
		}
		a.printf(msgClientNext, nextRoaming, a.nextCommand(args...))
	case focus == diagnose.SymptomAddress && c.IPv4Status() == wireless.AddressPresent:
		a.printf(msgClientNext, nextAddress, a.nextCommand("conflicts", "--ip", c.IPv4.String()))
	case focus != diagnose.SymptomConnect && focus != diagnose.SymptomAddress && c.APName != "" && !strings.HasPrefix(c.APName, "-"):
		a.printf(msgClientNext, nextCompare, a.nextCommand("ap", c.APName))
	default:
		a.printf(msgClientNext, nextIdentity, a.nextCommand("find", mac))
	}
}

func (a *app) renderClient(v *wireless.ClientView, rep diagnose.Report) {
	c := v.Client
	model, apIP := "-", "-"
	if v.APVerified && v.AP != nil {
		model, apIP = dash(v.AP.Model), addrCell(v.AP.IP)
	}
	a.printf(msgLocation, c.APName, model, apIP, c.RadioID, dash(associationBand(v).String()), c.Channel, dash(c.Bandwidth), macCell(c.BSSID))
	a.printf(msgNetwork, c.SSID, intCell(c.VLAN), addrCell(c.IPv4), addrCell(c.IPv6), dash(c.Username))
	a.printf(msgAccess+"\n", dash(v.Access.String()))
	if len(v.Sessions) == 0 {
		a.printf(msgClientNoSession)
	}
	for _, s := range v.Sessions {
		a.printf(msgSession, s.Kind, dash(s.Username), dash(s.Domain), dash(s.Method), intCell(s.InitialVLAN),
			intCell(s.AuthorizedVLAN), timeCell(s.OnlineSince), durationCell(s.Online))
	}
	if v.Chain.Template != "" {
		portal := ""
		if v.Chain.PortalURL != "" {
			portal = fmt.Sprintf(msgPortal, v.Chain.PortalURL)
		}
		a.printf(msgChain, v.Chain.Template, dash(v.Chain.Domain), dash(v.Chain.Scheme), dash(strings.Join(v.Chain.Servers, "/")), portal)
	}
	sig := rep.Signal
	dbm := ""
	if sig.Estimated {
		dbm = fmt.Sprintf(msgDBm, sig.DBm)
	}
	noise := "-"
	if sig.NoiseFloor != 0 {
		noise = fmt.Sprintf("%d dBm", sig.NoiseFloor)
	}
	a.printf(msgLink, rssiCell(c.RSSI), dbm, noise, clientUsage(sig), dash(c.Mode), dash(c.Bandwidth), c.RxRate, c.TxRate, c.RxKbps, c.TxKbps)
	if len(rep.Quality.Factors) > 0 {
		a.printf(msgFactors, factorsText(rep.Quality))
	}
	a.printf(msgOnline, durationCell(c.Online), dash(c.Roam), c.SleepCount)
	a.printf(msgDiagnosis, levelWords[rep.Level.String()])
	hidden := 0
	for _, f := range rep.Findings {
		if f.Level == diagnose.LevelOK && !a.verbose {
			hidden++
			continue
		}
		prefix := fmt.Sprintf("  [%s] %-4s ", levelWords[f.Level.String()], layerWords[string(f.Layer)])
		a.printf("%s%s\n", prefix, wrap(safe(clientFinding(rep, f)), panelWidth-displayWidth(prefix), strings.Repeat(" ", displayWidth(prefix))))
	}
	if hidden > 0 {
		a.printf(msgHiddenOK, hidden)
	}
}

func clientUsage(s diagnose.Signal) string {
	if s.ChannelUsage == nil {
		return "-"
	}
	return percentCell(*s.ChannelUsage)
}

func clientBasis(code diagnose.Code) string {
	if label, ok := leadBasis[code]; ok {
		return label
	}
	return labelPending
}

// Preserve the original JSON finding. In a human panel separate the measured
// condition from a possible cause or a configuration change.
func clientFinding(rep diagnose.Report, f diagnose.Finding) string {
	switch {
	case f.Code == diagnose.CodeQuality:
		if rep.Quality.Cause == quality.CauseNone {
			return fmt.Sprintf(verdictQuality, rep.Quality.Grade.Word(), rep.Quality.Total)
		}
		return fmt.Sprintf(msgClientModel, rep.Quality.Cause.Word())
	case f.Code == diagnose.CodeLinkLocal:
		return msgClientLinkLocal
	case f.Code == diagnose.CodeRoamHistory && rep.Track != nil:
		return fmt.Sprintf(msgClientRoamEvents, len(rep.Track.Events))
	case f.Code == diagnose.CodePingPong && rep.Track != nil && rep.Track.PingPong != nil:
		if n := rep.Track.PingPong.Bounces; n > 0 {
			return fmt.Sprintf(msgClientRoamReturn, n)
		}
		return msgClientRoamBurst
	}
	return f.Message
}

func rssiCell(rssi int) string {
	if rssi <= 0 {
		return "-"
	}
	return fmt.Sprint(rssi)
}

func usageCell(r *wireless.Radio) string {
	if r == nil || !r.Measured() {
		return "-"
	}
	return percentCell(r.Usage)
}

// wrap breaks s into lines of at most width columns, indenting
// continuation lines.
func wrap(s string, width int, indent string) string {
	if width <= 10 || displayWidth(s) <= width {
		return s
	}
	var b strings.Builder
	w := 0
	for _, r := range s {
		rw := displayWidth(string(r))
		if w+rw > width {
			b.WriteString("\n" + indent)
			w = 0
		}
		b.WriteRune(r)
		w += rw
	}
	return b.String()
}

// verdict condenses a diagnosis into one line an operator reads first.
func verdict(rep diagnose.Report) string {
	q := rep.Quality
	parts := []string{fmt.Sprintf(verdictQuality, q.Grade.Word(), q.Total)}
	if q.Grade == quality.GradeUnknown {
		parts = []string{verdictUnscored}
	}
	if q.Cause != quality.CauseNone {
		parts = append(parts, fmt.Sprintf(msgClientModel, q.Cause.Word()))
	}
	if rep.Sticky.Suspected {
		parts = append(parts, fmt.Sprintf(verdictSticky, rep.Sticky.Confidence.Word()))
	}
	if rep.Track != nil && !rep.Track.Insufficient && rep.Track.PingPong != nil {
		parts = append(parts, verdictPingPong)
	}
	return strings.Join(parts, verdictSeparator)
}

func factorsText(q quality.Score) string {
	parts := make([]string, 0, len(q.Factors))
	for _, f := range quality.Factors() {
		if n, ok := q.Factors[f]; ok {
			parts = append(parts, fmt.Sprintf("%s %d", factorWords[f], n))
		}
	}
	return strings.Join(parts, "  ")
}
