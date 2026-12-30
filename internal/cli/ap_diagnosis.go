package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func (a *app) apProblems(ctx context.Context, ix *wireless.Index, views []wireless.APView, f *apFilter) error {
	hosts := make(map[string]bool)
	for i := range views {
		hosts[views[i].Controller.Host] = true
	}
	history, err := a.apHistoryFor(ctx, ix, hosts)
	if err != nil {
		return err
	}
	t := newTable(apProblemColumns...)
	for _, v := range views {
		s, _ := ix.Snapshot(v.Controller.Host)
		t.add(v.Controller.Label(), v.AP.Name, dash(string(v.AP.State)), dash(v.AP.TunnelRole.String()),
			apClientCount(s, v.APConflict, v.Clients), apHistoryLabel(history[v.AP]), f.conclusion(v))
	}
	return a.list(t)
}

func (a *app) explainAP(ix *wireless.Index, d apDetail, f *apFilter, h health.APHistory) {
	ap := d.AP
	s, _ := ix.Snapshot(d.Controller.Host)
	a.printf(apConclusion, f.conclusion(d.APView))
	at, bss := "-", apUnverified
	if s != nil {
		at = timeCell(s.AccessPoints.ObservedAt)
		if !d.APConflict && s.BSS.Status.Complete() && len(s.BSS.Issues) == 0 &&
			wireless.SessionTimeVerified(s.AccessPoints.ObservedAt, s.BSS.ObservedAt) {
			bss = fmt.Sprint(len(d.BSS))
		}
	}
	a.printf(apEvidence, at, dash(string(ap.State)), apMeasurements(ap))
	a.printf(apPeerLine, apPairText(d.APView, f.peers[ap]))
	// Detail rows can omit mirrored associations. This count describes
	// the reporting controller's table before deduplication or filtering.
	a.printf(apImpactLine, apClientCount(s, d.APConflict, d.APView.Clients), bss)
	a.printf(apHistoryLine, apHistoryText(h))
	check, focus := f.advice(d.APView, h)
	a.printf(apAdviceLine, check, a.nextCommand("health", "--focus", focus, "--detail"))
}

func apClientCount(s *wireless.Snapshot, conflict bool, count int) string {
	if s == nil || conflict || s.Station != nil || !s.Clients.Status.Complete() || len(s.Clients.Issues) != 0 ||
		!wireless.SessionTimeVerified(s.AccessPoints.ObservedAt, s.Clients.ObservedAt) {
		return apUnverified
	}
	return fmt.Sprint(count)
}

func apMeasurements(ap *wireless.AccessPoint) string {
	text := apMissingEcho
	if _, ok := ap.EchoSample(); ok {
		text = fmt.Sprintf(apEvidenceEcho, ap.LostEchoes, ap.EchoRequests)
	}
	if ap.Running() {
		missing := len(ap.Radios) == 0
		for i := range ap.Radios {
			r := &ap.Radios[i]
			missing = missing || !r.OperationalKnown() || r.Up && !r.Measured()
		}
		if missing {
			text += apMissingRadios
		}
	} else if reason := ap.Extra["Tunnel down reason"]; reason != "" {
		text += fmt.Sprintf(apTunnelReason, reason)
	}
	return text
}

func apPairText(v wireless.APView, peer apPeer) string {
	if peer.AP == nil {
		return fmt.Sprintf(apNoPeer, dash(v.AP.TunnelRole.String()))
	}
	if peer.Conflict {
		return fmt.Sprintf(apRoleClaims, v.Controller.Host, peer.Host, v.AP.TunnelRole.String())
	}
	if !v.AP.Running() {
		return fmt.Sprintf(apIdlePeer, v.Controller.Host, peer.Host)
	}
	master, backup := v.Controller.Host, peer.Host
	if v.AP.TunnelRole == wireless.TunnelBackup {
		master, backup = backup, master
	}
	return fmt.Sprintf(apActivePeer, master, backup)
}

func apHistoryText(h health.APHistory) string {
	if h.Class == health.APUnverified {
		return apUnverified
	}
	text := fmt.Sprintf(apHistorySamples, apHistoryLabel(h), h.Samples, timeCell(h.Since))
	if !h.LastRun.IsZero() && h.LastRun.Before(h.Since) {
		text += fmt.Sprintf(apHistoryRun, timeCell(h.LastRun))
	}
	return text
}

func (f *apFilter) conclusion(v wireless.APView) string {
	var reasons []string
	switch {
	case v.APConflict:
		reasons = append(reasons, apIdentityConflict)
	case !v.AP.State.Known():
		reasons = append(reasons, apNoState)
	case v.AP.State == wireless.APIdle:
		reasons = append(reasons, apOffline)
	}
	peer := f.peers[v.AP]
	if peer.Conflict {
		reasons = append(reasons, apRoleConflict)
	}
	reasons = append(reasons, apAlertText(f.reports[v.AP].Alerts)...)
	if peer.AP != nil && !peer.Conflict {
		if alerts := apAlertText(f.reports[peer.AP].Alerts); len(alerts) > 0 {
			reasons = append(reasons, fmt.Sprintf(apPeerAlert, peer.Host, strings.Join(alerts, "、")))
		}
	}
	if len(reasons) != 0 {
		return strings.Join(reasons, "，")
	}
	if f.reports == nil {
		return apNoPolicy
	}
	if f.reports[v.AP].Missing {
		return apMissingMeasurements
	}
	return apNoAlerts
}

func apAlertText(alerts []health.APAlert) []string {
	var reasons []string
	for _, alert := range alerts {
		switch alert.Rule {
		case health.RuleAPEchoLoss:
			reasons = append(reasons, fmt.Sprintf(apEchoAlert, alert.Actual))
		case health.RuleRadioBusy:
			reasons = append(reasons, fmt.Sprintf(apRadioBusy, alert.Radio, alert.Actual))
		case health.RuleRadioDown:
			reasons = append(reasons, fmt.Sprintf(apRadioDown, alert.Radio))
		}
	}
	return reasons
}

func (f *apFilter) advice(v wireless.APView, h health.APHistory) (check, focus string) {
	peer := f.peers[v.AP]
	switch {
	case v.APConflict || !v.AP.State.Known():
		return apCheckID, "ap"
	case peer.Conflict:
		return apCheckRole, "redundancy"
	case h.Class == health.APFlapping:
		return apCheckFlapping, "ap"
	case h.Class == health.APPersistentIdle:
		return apCheckPersistent, "ap"
	case !v.AP.Running():
		return apCheckIdle, "ap"
	}
	for _, alert := range f.reports[v.AP].Alerts {
		switch alert.Rule {
		case health.RuleAPEchoLoss:
			return apCheckEcho, "ap"
		case health.RuleRadioBusy, health.RuleRadioDown:
			return apCheckRadio, "rf"
		}
	}
	if alerts := f.reports[peer.AP].Alerts; len(alerts) != 0 {
		return apCheckPeer, shiftRules[alerts[0].Rule].focus
	}
	if peer.AP == nil && v.AP.TunnelRole == wireless.TunnelBackup {
		return apCheckRole, "redundancy"
	}
	return apCheckRoutine, "ap"
}
