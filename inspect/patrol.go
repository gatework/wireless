package inspect

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"slices"
	"strconv"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

// Patrol pins authorized controllers and decisions to one database generation.
// A failed read of an explicitly selected collection never falls back to "current".
func (r *Reader) Patrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	p, err := guarded(ctx, r, func(ctx context.Context) (patrol.Report, error) {
		return r.patrol(ctx, q)
	})
	// A new environment can have an authorized inventory but no database yet.
	// Like controller.list, show that scope without initializing a store.
	if errors.Is(err, fs.ErrNotExist) && q.After == "" {
		if n := len(r.current("")); n > 0 {
			return emptyPatrol(&patrol.Coverage{Unit: "台 AC", Selected: n}), ctx.Err()
		}
	}
	return p, err
}

func emptyPatrol(c *patrol.Coverage) patrol.Report {
	c.NextAction = patrolRead("coverage", msgCheckCoverage, Query{})
	return patrol.Report{ObservationCoverage: c, Gaps: []string{"observation_unavailable"}, NextAction: patrolRead("controller.list", msgControllerRecords, Query{})}
}

func (r *Reader) patrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	var p patrol.Report
	current := r.current("")
	if len(current) == 0 {
		return p, environment.ErrReplayUnavailable
	}
	coverage, runs, err := r.patrolContext(ctx, current, q)
	if err != nil {
		return p, err
	}
	p.ObservationCoverage = coverage
	if q.After == "" {
		if len(runs) == 0 {
			return emptyPatrol(coverage), ctx.Err()
		}
		if runs[0].Failed > 0 {
			p.Gaps = append(p.Gaps, "latest_incomplete")
			if runs[0].Failed == runs[0].Members && len(runs) > 1 {
				runs = runs[1:]
			}
		}
		q.After = runs[0].ID
	}
	rules, err := catalog()
	if err != nil {
		return p, err
	}
	b, err := r.readEvaluation(ctx, q.After, Query{}, rules, true)
	if err != nil {
		return p, err
	}
	coverage.Members = len(b.keys)
	p.After = q.After
	p.Source = "wireless_assessment"
	if b.reviewed {
		p.Source = "wireless_offline_review"
	}
	p.Coverage = map[string]int{"controllers_expected": len(current), "controllers_present": len(b.keys)}
	if len(current) != len(b.keys) {
		p.Gaps = append(p.Gaps, "partial_inventory")
	}
	var a evaluation
	if q.Before != "" {
		a, err = r.readEvaluation(ctx, q.Before, Query{}, rules, true)
		switch {
		case errors.Is(err, environment.ErrReplayUnavailable):
			p.Gaps = append(p.Gaps, "before_assessment_unavailable")
			a = evaluation{}
		case err != nil:
			return patrol.Report{}, err
		default:
			p.Before = q.Before
		}
	}
	for key, d := range current {
		if b.sites[key] != d.Site {
			delete(b.sites, key)
		}
		if !q.Assistant {
			b.names[key] = cmp.Or(d.Name, d.Mgmt.String())
		}
	}
	if err := projectPatrol(ctx, &p, q, a, b, rules, r.Freshness); err != nil {
		return p, err
	}
	err = r.enrichPatrol(ctx, &p, q, runs)
	return p, err
}

func (r *Reader) enrichPatrol(ctx context.Context, p *patrol.Report, q patrol.Query, runs []environment.BatchSummary) error {
	if q.Focus != "redundancy" {
		if err := r.classifyPatrolAPs(ctx, p, runs, q.Now); err != nil {
			return err
		}
	}
	if len(runs) > 0 {
		if err := r.addPatrolContext(ctx, p, q, runs); err != nil {
			return err
		}
	}
	if q.Focus == "redundancy" || len(r.RedundancyExpectations.groups) > 0 {
		if err := r.focusRedundancy(ctx, p, q); err != nil {
			return err
		}
	}
	if q.Focus == "ap" && !q.Filtered {
		p.Breakdown = apHistoryCounts(p.Items)
	}
	return ctx.Err()
}

// Ordinary collection has no saved assessments. Only in that case evaluate
// the verified sweep in memory, without mixing current and historical policies.
func (r *Reader) review(ctx context.Context, e *evaluation, sweeps []*sweep, rules map[assess.RuleID]assess.Meta) error {
	byHost := make(map[string]*sweep, len(sweeps))
	witnesses := map[string]health.ClientWitness{}
	snaps := make([]*wireless.Snapshot, 0, len(sweeps))
	for _, s := range sweeps {
		host := s.snapshot.Controller.Host
		if byHost[host] != nil {
			return environment.ErrReplayUnavailable
		}
		byHost[host] = s
		snaps = append(snaps, s.snapshot)
		if ref := s.refs[clients]; e.fleet {
			ap := s.refs[aps]
			witnesses[host] = health.ClientWitness{DeviceKey: s.key, ObservationID: ref.ID, ObservedAt: ref.ObservedAt, APObservationID: ap.ID, APObservedAt: ap.ObservedAt}
		}
	}
	report, err := r.Inspector.RunWitnessed(ctx, wireless.NewIndex(snaps...), witnesses)
	if err != nil {
		return err
	}
	for _, c := range report.Controllers {
		s := byHost[c.Controller.Host]
		if s == nil {
			return environment.ErrReplayUnavailable
		}
		r.reviewController(e, s, c, rules)
	}
	return ctx.Err()
}

func (r *Reader) reviewController(e *evaluation, s *sweep, c health.ControllerReport, rules map[assess.RuleID]assess.Meta) {
	severities := map[assess.RuleID]assess.Severity{}
	for _, f := range c.Assessment.Findings {
		severities[f.Rule] = max(severities[f.Rule], f.Severity)
	}
	for _, o := range c.Assessment.Rules {
		if o.Rule == health.RuleDuplicateMAC && !e.fleet {
			continue
		}
		m := rules[o.Rule]
		ref, ok := s.original(m)
		if !ok || o.State != assess.RuleRan {
			if o.State != assess.RuleDisabled {
				e.incomplete = true
			}
			continue
		}
		status := "pass"
		if o.Findings > 0 {
			status = "fail"
		} else if c.Unobserved(o.Rule) {
			status = "unobserved"
		}
		base := assess.Observation{DeviceKey: s.key, Rule: string(o.Rule), Status: status, Severity: cmp.Or(severities[o.Rule], m.Severity).String(), ObservationID: ref.ID, ObservedAt: ref.ObservedAt}
		e.refs[ref.ID] = ref
		e.rows = append(e.rows, r.Inspector.Outcomes(c, base)...)
	}
}

// The decision witness is the oldest required command, but each dimension
// has a different reuse window. A recent AP table cannot extend client TTL.
type patrolClocks struct {
	now      time.Time
	policy   cache.Policy
	fleetGap string
}

func (c patrolClocks) check(at time.Time, ttl time.Duration) string {
	switch {
	case at.IsZero() || ttl <= 0 || c.now.IsZero():
		return "missing_freshness"
	case at.After(c.now):
		return "future_evidence"
	case c.now.Sub(at) > ttl:
		return "stale_evidence"
	default:
		return ""
	}
}

// An invalid or future clock takes priority over a stale but genuine sample.
func clockGap(gap, next string) string {
	if gap == "" || next == "future_evidence" || gap == "stale_evidence" && next != "" {
		return next
	}
	return gap
}

func (c patrolClocks) gap(e evaluation, row assess.Observation, m assess.Meta) string {
	if row.ObservationID == "" || row.ObservedAt.IsZero() {
		return "incomplete_assessment"
	}
	if row.ObservedAt.After(c.now) {
		return "future_evidence"
	}
	samples := e.samples[row.DeviceKey]
	maxAge := time.Duration(0)
	gap := ""
	for _, d := range m.Requires {
		if d == health.DimensionFleetClients {
			gap = clockGap(gap, c.fleetGap)
			continue
		}
		ttl := c.policy.TTLOf(d)
		gap = clockGap(gap, c.check(samples[d], ttl))
		if maxAge == 0 || ttl < maxAge {
			maxAge = ttl
		}
	}
	if d := health.Supplemental(m.ID); d != "" && !samples[d].IsZero() {
		maxAge = c.policy.TTLOf(d)
		gap = clockGap(gap, c.check(samples[d], maxAge))
	}
	if !row.SupportingAt.IsZero() {
		gap = clockGap(gap, c.check(row.SupportingAt, maxAge))
	}
	for _, proof := range row.Evidence {
		if proof.Dimension == "" || proof.Quality != "complete" || proof.ObservationID == "" {
			return "incomplete_assessment"
		}
		gap = clockGap(gap, c.check(proof.ObservedAt, c.policy.TTLOf(evidence.Dimension(proof.Dimension))))
	}
	return gap
}

func (c patrolClocks) coverage(p *patrol.Report, b evaluation, rules map[assess.RuleID]assess.Meta) bool {
	fresh := false
	valid := map[string]bool{}
	for _, row := range b.rows {
		if row.Rule == string(health.RuleDuplicateMAC) && !b.fleet {
			continue
		}
		if row.Status != "fail" && row.Status != "pass" {
			if row.Status == "incomplete" || row.Status == "failed" {
				p.Gaps = append(p.Gaps, "incomplete_assessment")
			}
			continue
		}
		code := c.gap(b, row, rules[assess.RuleID(row.Rule)])
		if code != "" && !slices.Contains(p.Gaps, code) {
			p.Gaps = append(p.Gaps, code)
		}
		if code != "" && code != "stale_evidence" {
			continue
		}
		fresh = fresh || code == ""
		valid[row.DeviceKey] = true
		if row.ObservedAt.After(p.ObservedAt) {
			p.ObservedAt = row.ObservedAt.UTC()
		}
	}
	p.Checked = len(valid)
	if p.Coverage != nil {
		p.Coverage["controllers_assessed"] = p.Checked
	}
	if p.Checked < len(b.keys) {
		p.Gaps = append(p.Gaps, "assessment_unavailable")
	}
	return fresh
}

func projectPatrol(ctx context.Context, p *patrol.Report, q patrol.Query, a, b evaluation, rules map[assess.RuleID]assess.Meta, policy cache.Policy) error {
	if a.incomplete || b.incomplete {
		p.Gaps = append(p.Gaps, "incomplete_assessment")
	}
	clocks := patrolClocks{now: q.Now, policy: policy}
	if b.fleet {
		for _, key := range b.keys {
			if code := clocks.check(b.samples[key][clients], policy.TTLOf(clients)); code != "" {
				clocks.fleetGap = clockGap(clocks.fleetGap, code)
			}
		}
	}
	if !b.fleet && len(b.keys) > 1 || p.Before != "" && a.fleet != b.fleet {
		p.Gaps = append(p.Gaps, "risk_evidence_incomplete")
	}
	fresh := clocks.coverage(p, b, rules)
	switch {
	case p.Before == "":
	case len(a.rows) == 0 || len(b.rows) == 0:
		p.Gaps = append(p.Gaps, "assessment_unavailable")
	case !slices.Equal(a.keys, b.keys):
		p.Gaps = append(p.Gaps, "scope_changed")
	case a.reviewed != b.reviewed:
		p.Gaps = append(p.Gaps, "assessment_source_changed")
	default:
		p.Comparable = fresh
		if fresh {
			alignRegistrations(a, b)
		}
	}
	for _, t := range assess.Compare(a.rows, b.rows) {
		if err := ctx.Err(); err != nil {
			return err
		}
		row := patrolFailure(a, b, &t)
		if row == nil {
			continue
		}
		obj := object(row.DeviceKey, row.Subject)
		meta := rules[assess.RuleID(row.Rule)]
		status := clocks.transition(p, a, b, &t, obj, meta)
		item := patrolItem(q, obj, a, b, t, meta, status)
		item.HistoryDeviceKey, item.HistoryObjectKey = obj.DeviceKey, obj.APKey
		b.bindPatrolEvent(&item, q, obj, t, clocks.gap(b, *row, meta))
		item.Topics = patrolTopics(meta.ID)
		item.NextAction = patrolReview(p, obj, item, a, b)
		if item.NextAction != nil {
			item.Next = item.NextAction.Operation
		}
		reviewWireless(&item, b, t, meta)
		p.Items = append(p.Items, item)
	}
	return ctx.Err()
}

// Each fleet claim needs its own complete sweep. A missing baseline
// cannot suppress a current failure or provide comparison evidence.
func patrolFailure(a, b evaluation, t *assess.Transition) *assess.Observation {
	row := cmp.Or(t.After, t.Before)
	if row.Rule == string(health.RuleDuplicateMAC) {
		if !b.fleet {
			return nil
		}
		if !a.fleet {
			t.Before = nil
			t.State, t.Reason = "incomparable", "risk_evidence_incomplete"
		}
	}
	if t.After != nil && t.After.Status == "fail" || t.Before != nil && t.Before.Status == "fail" {
		return row
	}
	return nil
}

func (c patrolClocks) transition(p *patrol.Report, a, b evaluation, t *assess.Transition, obj ObjectRef, m assess.Meta) string {
	if !p.Comparable {
		t.State = "incomparable"
	} else if t.State != "incomparable" {
		if reason := discontinuity(a, b, obj, m); reason != "" {
			t.State, t.Reason = "incomparable", reason
		}
	}
	code := ""
	if t.After != nil {
		code = c.gap(b, *t.After, m)
		if code != "" {
			t.State, t.Reason = "incomparable", code
		}
	}
	if t.State == "incomparable" && p.Comparable && t.Reason != "" && !slices.Contains(p.Gaps, t.Reason) {
		p.Gaps = append(p.Gaps, t.Reason)
	}
	switch {
	case t.After != nil && t.After.Status == "fail" && (code == "" || code == "stale_evidence"):
		return "fail"
	case t.State == "resolved":
		return "pass"
	default:
		return "unknown"
	}
}

func patrolItem(q patrol.Query, obj ObjectRef, a, b evaluation, t assess.Transition, meta assess.Meta, status string) patrol.Item {
	row := cmp.Or(t.After, t.Before)
	item := patrol.Item{Subject: cmp.Or(obj.APKey, obj.ObjectKey, obj.DeviceKey), Rule: row.Rule, Severity: meta.Severity.String(), Summary: meta.Title, Change: t.State, Status: status, Next: "wireless.risk.list"}
	if controller := b.names[obj.DeviceKey]; !q.Assistant && controller != "" {
		item.Subject = term.SingleLine(controller)
		if name := cmp.Or(b.names[obj.APKey], a.names[obj.APKey]); name != "" {
			item.Subject += "/" + term.SingleLine(name)
		} else if obj.ObjectKey != "" {
			item.Subject += "/" + obj.ObjectKey
		}
	}
	if obj.RadioID > 0 {
		item.Subject += "/radio/" + strconv.Itoa(obj.RadioID)
	}
	switch {
	case b.reviewed:
		item.Next = "wireless.controller.get"
	case !a.reviewed && len(a.keys) > 0:
		item.Next = "wireless.risk.compare"
	}
	switch status {
	case "pass":
		item.Summary = "本轮复核通过，上轮发现" + meta.Title
	case "unknown":
		item.Summary = "证据不足，需复核" + meta.Title
	case "fail":
		patrolImpact(&item, obj, meta.ID, t.Reason == "stale_evidence")
		if severity, err := assess.ParseSeverity(row.Severity); err == nil {
			item.Severity = severity.String()
		}
	}
	for _, o := range []*assess.Observation{t.Before, t.After} {
		if o != nil && o.ObservationID != "" {
			item.Evidence = append(item.Evidence, o.ObservationID)
		}
	}
	return item
}

// A pinned observation cannot establish AP history. As in risk.summary, keep
// the finding, but do not promote an idle registration to a physical outage.
func patrolImpact(item *patrol.Item, obj ObjectRef, rule assess.RuleID, stale bool) {
	// Expiration preserves the historical failure, not its current impact.
	if stale {
		item.Confirmation = ConfirmationNeedsVerification
		item.Summary += "，观测已过期，影响待核实"
		return
	}
	o := health.Occurrence{Finding: &assess.Finding{Rule: rule}}
	if o.NeedsVerification() {
		item.Confirmation = ConfirmationNeedsVerification
		item.Summary += "，影响待核实"
		return
	}
	item.Confirmation = ConfirmationObserved
	item.Impact = 1
	if rule == health.RuleAPEchoLoss {
		item.Unit = "条 CAPWAP 隧道"
		return
	}
	item.Unit = cmp.Or(map[string]string{"ap": "条 AP 观测", "radio": "射频", "client": "终端", "controller": "控制器"}[obj.Kind], "对象")
}

func patrolTopics(rule assess.RuleID) []string {
	switch {
	case rule == health.RuleDuplicateMAC:
		return []string{"redundancy"}
	case health.AppliesToAP(rule):
		return []string{"ap"}
	default:
		return nil
	}
}

// The focus uses the assessment itself, never the separate inventory reference.
func (r *Reader) focusRedundancy(ctx context.Context, p *patrol.Report, q patrol.Query) error {
	now := q.Now
	action := patrolRead("redundancy", msgReadRedundancy, Query{CollectionID: p.After})
	if q.Focus == "redundancy" {
		p.NextAction = action
	}
	page, err := r.redundancy(ctx, Query{CollectionID: p.After}, now)
	if err != nil && !errors.Is(err, environment.ErrReplayUnavailable) {
		return err
	}
	if len(page.Rows) != 0 {
		r.addExpectationFindings(p, page.Rows[0], action, q)
	}
	if len(page.Rows) == 0 || !page.Rows[0].Complete {
		if ref := p.ObservationCoverage.Reference; q.Focus == "redundancy" && ref != nil && ref.ID != p.After {
			p.NextAction = patrolRead("redundancy", msgHistoricalRedundancy, Query{CollectionID: ref.ID})
		}
		if !slices.Contains(p.Gaps, "partial_inventory") {
			p.Gaps = append(p.Gaps, "incomplete_collection")
		}
		return ctx.Err()
	}
	row := page.Rows[0]
	for _, gap := range page.Gaps {
		if !slices.Contains(p.Gaps, gap) {
			p.Gaps = append(p.Gaps, gap)
		}
	}
	if q.Focus == "redundancy" {
		p.Breakdown = redundancyCounts(row)
	}
	return ctx.Err()
}

// Fleet completeness is derived by the evaluator, never requested as a
// command. Only the actual collection dimensions belong in round matching.
func reviewWireless(it *patrol.Item, b evaluation, t assess.Transition, m assess.Meta) {
	row := cmp.Or(t.After, t.Before)
	it.Identity = row.DeviceKey + "\x00" + row.Subject
	it.ObservedAt = row.ObservedAt
	it.Unobserved = row.ObservationID == "" || row.ObservedAt.IsZero()
	it.Layer = "runtime"
	if len(m.Requires) == 1 && m.Requires[0] == wireless.DimensionConfiguration {
		it.Layer = "configuration"
	}
	for _, d := range m.Requires {
		if d != health.DimensionFleetClients {
			it.Dimensions = append(it.Dimensions, string(d))
		}
	}
	if d := health.Supplemental(m.ID); d != "" && !b.samples[row.DeviceKey][d].IsZero() {
		it.Dimensions = append(it.Dimensions, string(d))
	}
	if it.Status == "unknown" || t.Reason == "stale_evidence" {
		it.Gaps = []string{cmp.Or(t.Reason, "incomplete_assessment")}
	}
	switch m.ID {
	case health.RuleAPNotRunning, health.RuleAPEchoLoss, health.RuleRadioDown:
		it.Verify = []string{"核对同一 AP 的序列号、MAC、主备隧道和控制器接管记录。", "按已核实的 AP 接入绑定复核交换机端口、PoE 与上联，缺少绑定时保留待核。", "核对变更后同一受影响终端的认证及业务访问回执。"}
	case health.RuleDuplicateMAC, health.RuleClientNoSession, health.RuleClientNoIPv4:
		it.Verify = []string{"核对同一终端、SSID 和时段的完整 AC 关联表，排除主备副本和采样缺口。", "核对接入认证、授权 VLAN 和地址分配记录，以受影响终端的访问回执确认业务。"}
	default:
		it.Verify = []string{"核对同一控制器、AP 和业务范围内的运行记录及采样时间。", "核对整改后同一受影响终端的认证与端到端访问结果。"}
	}
}
