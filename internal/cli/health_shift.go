package cli

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func (a *app) renderHealth(ctx context.Context, ix *wireless.Index, r health.Report, s healthStats, v healthView) error {
	unassessed := s.ran == 0 && s.total == 0
	if unassessed {
		a.printf(msgHealthEmpty, len(r.Controllers))
	} else {
		a.printf(msgShift, len(r.Controllers), s.total, s.counts[assess.SeverityCritical], s.counts[assess.SeverityHigh], s.counts[assess.SeverityMedium], s.counts[assess.SeverityLow], s.counts[assess.SeverityInfo])
	}
	a.printf(msgShiftCoverage, s.ran, s.skipped, s.optional, s.failed, s.disabled)
	if s.partial > 0 {
		a.printf(msgShiftIncomplete, s.partial)
	}
	a.observationSummary(ix)
	if r.CollectionID != "" && unassessed {
		a.printf(msgBaselineSkipped, r.CollectionID, a.nextCommand("coverage"))
	} else {
		a.showBaseline(ctx, r.CollectionID)
	}
	if s.collectionPartial {
		a.printf(msgBaselinePartial)
	}
	if s.unaligned > 0 {
		a.printf(msgShiftClock, s.unaligned)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if v.threshold != assess.SeverityUnset && s.highest >= v.threshold {
		a.printf(msgThreshold, v.threshold)
	}
	if v.focus == "evidence" {
		return a.renderGaps(ix, s, v)
	}
	if (v.focus == "" || v.focus == "redundancy") && (!unassessed || ix.Tunnels().Totals().APRows > 0) {
		a.showRoles(ix, v)
	}
	if !unassessed {
		if err := a.renderHealthFindings(ctx, ix, r, s.total, v); err != nil {
			return err
		}
	}
	if len(s.gaps) > 0 {
		a.printf(msgHealthCheck, a.nextCommand("health", "--focus", "evidence"))
	}
	return nil
}

func (a *app) renderHealthFindings(ctx context.Context, ix *wireless.Index, r health.Report, total int, v healthView) error {
	var history map[*wireless.AccessPoint]health.APHistory
	if hosts := idleHosts(r); (v.focus == "" || v.focus == "ap") && len(hosts) > 0 {
		var err error
		history, err = a.apHistoryFor(ctx, ix, hosts)
		if err != nil {
			return err
		}
	}
	issues := r.Issues(ix, history)
	a.shiftTotals(issues, v)
	if total == 0 && v.focus == "" && v.severity == assess.SeverityUnset {
		a.printf(msgHealthNone)
	}
	return a.showIssues(ix, issues, v)
}

func idleHosts(r health.Report) map[string]bool {
	hosts := map[string]bool{}
	for _, row := range r.Controllers {
		for _, f := range row.Assessment.Findings {
			if f.Rule == health.RuleAPNotRunning {
				hosts[row.Controller.Host] = true
				break
			}
		}
	}
	return hosts
}

func (a *app) shiftTotals(issues []health.Issue, v healthView) {
	count := map[health.Priority]int{}
	for _, g := range issues {
		if v.accepts(g) {
			count[g.Priority]++
		}
	}
	a.printf(msgWork, count[health.PriorityAct], count[health.PriorityWatch], count[health.PriorityImprove], count[health.PriorityVerify])
	if v.focus != "" && v.focus != "ap" {
		return
	}
	for _, g := range issues {
		if g.Rule == health.RuleAPNotRunning && g.Priority == health.PriorityVerify && v.accepts(g) {
			a.printf(msgShiftPending, len(g.Occurrences), g.APs)
		}
	}
}

func (v *healthView) accepts(g health.Issue) bool {
	if v.severity != assess.SeverityUnset && v.severity != g.Severity {
		return false
	}
	return v.focus == "" || v.focus == shiftRules[g.Rule].focus ||
		v.focus == "client" && g.Rule == health.RuleDuplicateMAC
}

func (a *app) showIssues(ix *wireless.Index, all []health.Issue, v healthView) error {
	var matched []health.Issue
	n := 0
	for _, g := range all {
		if v.accepts(g) {
			matched = append(matched, g)
			n += len(g.Occurrences)
		}
	}
	if v.focus != "" || v.severity != assess.SeverityUnset {
		if n == 0 {
			if v.focus == "redundancy" {
				a.printf(msgRoleNoAlert)
				if !v.detail {
					a.printf(msgHealthStep, a.nextCommand("health", "--focus", "redundancy", "--detail"))
				}
			} else {
				a.printf(msgHealthNoHit)
			}
			return nil
		}
		a.printf(msgHealthMatched, len(matched), n)
	}
	if len(matched) == 0 {
		return nil
	}
	if v.detail {
		return a.issueDetails(ix, matched, v.limit, n)
	}
	t := newTable(headHealthSummary...)
	for i, g := range matched {
		if v.limit > 0 && i >= v.limit {
			break
		}
		label := shiftRules[g.Rule]
		impact := fmt.Sprintf(msgACImpact, g.Controllers)
		if g.APs > 0 {
			impact = fmt.Sprintf(msgAPImpact, g.APs)
		}
		t.add(priorityWords[g.Priority], severityWords[g.Severity.String()], firstNonEmpty(label.title, string(g.Rule)),
			fmt.Sprint(len(g.Occurrences)), impact, label.focus)
	}
	if err := t.render(a.env.Stdout); err != nil {
		return err
	}
	if v.limit > 0 && len(matched) > v.limit {
		a.printf(msgMoreIssues, v.limit, len(matched), len(matched)-v.limit)
	}
	args := []string{"health", "--focus", firstNonEmpty(v.focus, shiftRules[matched[0].Rule].focus), "--detail"}
	if v.severity != assess.SeverityUnset {
		args = append(args, "--severity", v.severity.String())
	}
	a.printf(msgHealthStep, a.nextCommand(args...))
	return nil
}

func (a *app) issueDetails(ix *wireless.Index, groups []health.Issue, limit, total int) error {
	catalog, err := health.Catalog()
	if err != nil {
		return err
	}
	n := 0
	for _, g := range groups {
		rule, ok := catalog.Lookup(g.Rule)
		var meta assess.Meta
		if ok {
			meta = rule.Meta()
		}
		for _, o := range g.Occurrences {
			if limit > 0 && n == limit {
				a.printf(msgMoreDetails, n, total)
				return nil
			}
			n++
			f := o.Finding
			object := subjectObject(f.Subject)
			a.printf(msgIssueDetail, priorityWords[g.Priority], severityWords[g.Severity.String()], f.Title, f.Rule, o.Controller.Label(), object)
			actual := f.Actual
			if f.Rule == health.RuleAPNotRunning && o.AP != nil && actual != string(o.AP.State) {
				actual = msgIdleState
			}
			a.printf(msgIssueActual, dash(actual), dash(f.Expected), f.Detail)
			a.printf(msgIssueTrace, traceOf(ix, o, meta))
			if o.TimeMismatch {
				a.printf(msgIssueClock)
			}
			if f.Rule == health.RuleAPNotRunning {
				if o.SharedIdle {
					a.printf(msgSharedIdle)
				}
				a.printf(msgIssueHistory, apHistoryLabel(o.History), o.History.Samples, timeCell(o.History.LastRun))
			}
			a.printf(msgIssueNext, shiftRules[f.Rule].check)
			if n == 1 {
				a.issueCommand(o)
			}
		}
	}
	return nil
}

type roleRow struct {
	rank                  int
	label, host, peer, ap string
}

func (a *app) showRoles(ix *wireless.Index, v healthView) {
	view := ix.Tunnels()
	totals := view.Totals()
	conflicts := 0
	detail := v.focus == "redundancy" && v.detail
	var hosts map[*wireless.AccessPoint]string
	if detail {
		hosts = make(map[*wireless.AccessPoint]string, totals.APRows)
	}
	for item := range ix.Physical().AccessPoints() {
		if view.RoleConflict(item.AP) != nil {
			conflicts++
		}
		if detail {
			hosts[item.AP] = item.Controller.Host
		}
	}
	a.printf(msgRoleCheck, totals.BackupReplicas, totals.IdleReplicas, totals.UnpairedBackups, conflicts/2)
	if v.focus != "redundancy" {
		return
	}
	a.printf(msgRoleHint)
	rows := roleRows(view, hosts)
	for i, row := range rows {
		if v.limit > 0 && i >= v.limit {
			a.printf(msgMoreRoles, i, len(rows))
			break
		}
		a.printf(msgRolePair, row.label, row.host, dash(row.peer), row.ap)
	}
}

func roleRows(view wireless.TunnelView, hosts map[*wireless.AccessPoint]string) []roleRow {
	var rows []roleRow
	for ap, host := range hosts {
		peer := view.PeerHost(ap)
		switch {
		case view.RoleConflict(ap) != nil:
			if other := hosts[view.RoleConflict(ap)]; host < other {
				rows = append(rows, roleRow{0, msgRoleConflict + " " + ap.TunnelRole.String(), host, other, ap.Name})
			}
		case ap.TunnelRole == wireless.TunnelBackup && peer == "":
			rows = append(rows, roleRow{1, msgRoleUnpaired, host, "", ap.Name})
		case !ap.Running() && view.APReplica(ap):
			rows = append(rows, roleRow{2, msgRoleIdle, hosts[view.APPrimary(ap)], host, ap.Name})
		case peer != "" && !view.APReplica(ap):
			rows = append(rows, roleRow{3, msgRoleOK, host, peer, ap.Name})
		}
	}
	slices.SortFunc(rows, func(x, y roleRow) int {
		return cmp.Or(cmp.Compare(x.rank, y.rank), cmp.Compare(x.host, y.host), cmp.Compare(x.peer, y.peer), cmp.Compare(x.ap, y.ap))
	})
	return rows
}

// Build the first drill-down from a structured identifier. Never use
// free text such as a rule explanation as command-line arguments.
func (a *app) issueCommand(o health.Occurrence) {
	if ap := o.AP; ap != nil && ap.Name != "" && !strings.HasPrefix(ap.Name, "-") {
		a.printf(msgHealthStep, a.nextCommand("ap", ap.Name))
		return
	}
	for _, part := range o.Finding.Subject.Parts() {
		if part.Kind != "client" {
			continue
		}
		if m, err := wireless.ParseMAC(part.Key); err == nil && !m.IsZero() && m.Unicast() {
			a.printf(msgHealthStep, a.nextCommand("client", m.H3C()))
			return
		}
	}
	switch o.Finding.Rule {
	case health.RuleRecentConflicts:
		a.printf(msgHealthStep, a.nextCommand("conflicts"))
	case health.RuleRadioDown:
		a.printf(msgHealthStep, a.nextCommand("ap", "--abnormal"))
	case health.RulePolicyConflict, health.RuleCochannel:
		a.printf(msgHealthStep, a.nextCommand("rf"))
	case health.RuleLicenseLow:
		a.printf(msgHealthStep, a.nextCommand("summary"))
	}
}
