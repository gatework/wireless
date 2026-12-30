package inspect

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func object(key, subject string) ObjectRef {
	out := ObjectRef{DeviceKey: key, Kind: "controller"}
	if subject == "controller" {
		return out
	}
	// Subject paths can contain SSIDs, group names and hardware serials.
	// Decode only reviewed fields. Even unknown subjects remain addressable.
	out.ObjectKey = string(evidence.NewHasher("wireless/subject/v1").String("device", key).String("subject", subject).Sum())
	out.Kind = "object"
	var parsed assess.Subject
	if parsed.UnmarshalText([]byte(subject)) != nil {
		return out
	}
	for _, part := range parsed.Parts() {
		switch part.Kind {
		case "ap":
			out.Kind = "ap"
			out.APKey = APKey(key, part.Key)
		case "radio":
			if id, err := strconv.Atoi(part.Key); err == nil && id > 0 {
				out.Kind = "radio"
				out.RadioID = id
			}
		case "client":
			if m, err := wireless.ParseMAC(part.Key); err == nil && !m.IsZero() {
				out.Kind = "client"
				out.MAC = m.String()
			}
		case "template", "band", "group", "policy":
			out.Kind = part.Kind
		}
	}
	return out
}

var catalog = sync.OnceValues(func() (map[assess.RuleID]assess.Meta, error) {
	c, err := health.Catalog()
	if err != nil {
		return nil, err
	}
	rules := map[assess.RuleID]assess.Meta{}
	for _, m := range c.Metas() {
		rules[m.ID] = m
	}
	return rules, nil
})

func (r *Reader) measurement(s *sweep, c health.ControllerReport, f assess.Finding, single bool) *Measurement {
	id, subject := f.Rule, f.Subject
	metric := func(param, op, unit string, value float64) *Measurement {
		threshold, ok := r.Inspector.NumericParam(id, param)
		if !ok {
			return nil
		}
		return &Measurement{Value: value, Unit: unit, Threshold: threshold, Operator: op}
	}
	if n, total, ok := c.Counts(f); ok {
		if total > 0 {
			param := "share_percent"
			if id == health.RuleCoverageHole {
				param = "weak_percent"
			}
			m := metric(param, "gte", "percent", float64(n)*100/float64(total))
			if m != nil {
				m.Numerator, m.Denominator = &n, &total
			}
			return m
		}
		if id == health.RuleStickyClients {
			return metric("min_clients", "gte", "count", float64(n))
		}
		if single {
			n = 1
		}
		return &Measurement{Value: float64(n), Unit: "count", Operator: "gt"}
	}
	if id == health.RuleLicenseLow {
		return metric("min_remaining", "lt", "count", float64(s.snapshot.Capacity.LicensesRemaining))
	}
	parts := subject.Parts()
	if len(parts) < 2 || parts[1].Kind != "ap" {
		return nil
	}
	if s.byAP == nil {
		s.byAP = make(map[string]*wireless.AccessPoint, len(s.snapshot.AccessPoints.Facts))
		for i := range s.snapshot.AccessPoints.Facts {
			a := &s.snapshot.AccessPoints.Facts[i]
			s.byAP[a.Name] = a
		}
	}
	ap, ok := s.byAP[parts[1].Key]
	if !ok {
		return nil
	}
	switch id {
	case health.RuleAPEchoLoss:
		return metric("max_loss_percent", "gt", "percent", ap.EchoLoss()*100)
	case health.RuleRadioBusy:
		n, _ := strconv.Atoi(subject.Key())
		if v, ok := ap.Radio(n); ok && v.Measured() {
			return metric("busy_percent", "gte", "percent", float64(v.Usage))
		}
	}
	return nil
}

// Risks evaluates only the authorized snapshots under today's configured
// policy. Historical evaluations are never overwritten or silently substituted.
func (r *Reader) Risks(ctx context.Context, q Query) (Page[Finding], error) {
	if err := ValidateQuery("risk.list", q); err != nil {
		return Page[Finding]{}, err
	}
	return guarded(ctx, r, func(ctx context.Context) (Page[Finding], error) { return r.risks(ctx, q, nil) })
}

func (r *Reader) risks(ctx context.Context, q Query, groups riskGroups) (Page[Finding], error) {
	p, err := newPage[Finding](r, q)
	if err != nil || r.Inspector == nil {
		return p, ErrQuery
	}
	rules, err := catalog()
	if err != nil {
		return p, err
	}
	keys, err := r.members(ctx, q.CollectionID, q.DeviceKey)
	if err != nil {
		return p, err
	}
	p.Scope.Devices = len(keys)
	byHost := map[string]*sweep{}
	witnesses := map[string]health.ClientWitness{}
	var snaps []*wireless.Snapshot
	var window sampleWindow
	dims := ruleDimensions(q.Rule, rules)
	for _, k := range keys {
		s, err := r.load(ctx, q.CollectionID, k, dims, collected)
		if err != nil {
			return Page[Finding]{}, err
		}
		s.discardIncomplete()
		if q.APKey != "" && s.selectedAP(q.APKey) == nil {
			continue
		}
		host := s.snapshot.Controller.Host
		if byHost[host] != nil {
			return Page[Finding]{}, ErrQuery
		}
		byHost[host] = s
		snaps = append(snaps, s.snapshot)
		s.recordRuleInputs(&p, dims, q.Rule)
		if s.verified(clients) {
			ref := s.refs[clients]
			window.add(ref.ObservedAt)
			ap := s.refs[aps]
			witnesses[host] = health.ClientWitness{DeviceKey: k, ObservationID: ref.ID, ObservedAt: ref.ObservedAt, APObservationID: ap.ID, APObservedAt: ap.ObservedAt}
		}
	}
	if q.APKey != "" && len(snaps) == 0 {
		p.gap("ap_unobserved")
		return p, ctx.Err()
	}
	if q.APKey == "" && (q.Rule == "" || q.Rule == string(health.RuleDuplicateMAC)) {
		complete, err := r.fleetScope(ctx, q.CollectionID, len(keys))
		if err != nil {
			return Page[Finding]{}, err
		}
		if !complete || len(witnesses) != len(keys) || !window.aligned() {
			p.gap("fleet_scope_required")
			witnesses = nil
		}
	}
	report, err := r.Inspector.RunWitnessed(ctx, wireless.NewIndex(snaps...), witnesses)
	if err != nil {
		return Page[Finding]{}, err
	}
	out := riskProjection{reader: r, page: p, query: q, groups: groups, witnesses: witnesses}
	return out.findings(ctx, report, byHost, rules)
}

func (s *sweep) recordRuleInputs(p *Page[Finding], dims []evidence.Dimension, rule string) {
	for _, d := range dims {
		if rule == string(health.RuleDuplicateMAC) && d == aps && !s.verified(d) {
			continue // Optional corroboration, never a missing fleet witness.
		}
		p.Observations = append(p.Observations, s.refs[d])
	}
}

func ruleDimensions(rule string, rules map[assess.RuleID]assess.Meta) []evidence.Dimension {
	dims := wireless.Dimensions()
	if rule == "" {
		return dims
	}
	required := evidenceDimensions(rules[assess.RuleID(rule)])
	return slices.DeleteFunc(dims, func(d evidence.Dimension) bool { return !slices.Contains(required, d) })
}

// Optional inputs influence how the device clock and access method are
// interpreted. A rule filter must not silently change their meaning.
func evidenceDimensions(meta assess.Meta) []evidence.Dimension {
	if extra := health.Supplemental(meta.ID); extra != "" {
		return append(slices.Clone(meta.Requires), extra)
	}
	return meta.Requires
}

func (s *sweep) selectedAP(key string) *wireless.AccessPoint {
	if key != "" {
		for i := range s.snapshot.AccessPoints.Facts {
			ap := &s.snapshot.AccessPoints.Facts[i]
			if APKey(s.key, ap.Name) == key {
				return ap
			}
		}
	}
	return nil
}

// Both operations apply the same authorization, evidence checks and filters.
// The summary path counts subjects without allocating a detailed result per row.
type riskProjection struct {
	reader    *Reader
	page      Page[Finding]
	query     Query
	groups    riskGroups
	witnesses map[string]health.ClientWitness
}

func (out *riskProjection) findings(ctx context.Context, report health.Report, byHost map[string]*sweep, rules map[assess.RuleID]assess.Meta) (Page[Finding], error) {
	q := out.query
	for _, c := range report.Controllers {
		s := byHost[c.Controller.Host]
		ruleGaps(&out.page, q.Rule, c, s.selectedAP(q.APKey))
		for _, f := range c.Assessment.Findings {
			if err := ctx.Err(); err != nil {
				return Page[Finding]{}, err
			}
			if q.Rule != "" && q.Rule != string(f.Rule) || q.Severity != "" && q.Severity != f.Severity.String() {
				continue
			}
			key := out.reader.riskKey(c, &f)
			if q.Confirmation != "" && q.Confirmation != key.confirmation {
				continue
			}
			if q.APKey != "" && (f.Rule == health.RuleRadioDown || f.Rule == health.RulePolicyConflict) {
				for _, subject := range c.Affected(f) {
					out.finding(s, f, key, rules[f.Rule], c, subject, true)
				}
				continue
			}
			out.finding(s, f, key, rules[f.Rule], c, f.Subject, false)
		}
	}
	return out.page, ctx.Err()
}

func (out *riskProjection) finding(s *sweep, f assess.Finding, key riskKey, meta assess.Meta, c health.ControllerReport, subject assess.Subject, single bool) {
	var obj ObjectRef
	if out.query.APKey != "" {
		obj = object(s.key, c.SubjectKey(subject))
		if obj.APKey != out.query.APKey {
			return
		}
	}
	if out.groups != nil {
		out.groups[key]++
		return
	}
	if !out.page.take() {
		return
	}
	if out.query.APKey == "" {
		obj = object(s.key, c.SubjectKey(subject))
	}
	ids := s.ids(evidenceDimensions(meta)...)
	if f.Rule == health.RuleDuplicateMAC {
		for _, field := range f.Fields {
			if field.Key != "observation_id" {
				continue
			}
			for _, w := range out.witnesses {
				if w.ObservationID == field.Value && !slices.Contains(ids, w.ObservationID) {
					ids = append(ids, w.ObservationID)
				}
			}
		}
	}
	out.page.Rows = append(out.page.Rows, Finding{Object: obj, Rule: string(f.Rule), Severity: f.Severity.String(), Basis: "reassessed",
		Confirmation: key.confirmation, Parameters: out.reader.parameters(meta), PolicyID: key.policy,
		Measurement: out.reader.measurement(s, c, f, single), EvidenceRefs: ids})
}

func ruleGaps(p *Page[Finding], rule string, report health.ControllerReport, ap *wireless.AccessPoint) {
	for _, state := range report.Assessment.Rules {
		if rule != "" && rule != string(state.Rule) || ap != nil && !health.AppliesToAP(state.Rule) {
			continue
		}
		if slices.Contains(state.Missing, "observation_time_mismatch") {
			p.gap("observation_time_mismatch")
		}
		if state.Rule == health.RulePingPong && state.State == assess.RuleSkipped {
			p.gap("roaming_history_required")
		}
		if ap != nil && state.State == assess.RuleRan {
			if gap := report.APCoverage(state.Rule, ap); gap != "" {
				p.gap(gap + "_" + string(state.Rule))
			}
			continue
		}
		if state.State == assess.RuleSkipped || state.State == assess.RuleFailed || rule != "" && state.State == assess.RuleDisabled || state.State == assess.RuleRan && (len(state.Missing) != 0 || report.Unobserved(state.Rule)) {
			p.gap("not_assessed_" + string(state.Rule))
		}
	}
}

func (r *Reader) parameters(meta assess.Meta) []Parameter {
	out := make([]Parameter, 0, len(meta.Params))
	for _, decl := range meta.Params {
		name := decl.Name()
		value, ok := r.Inspector.NumericParam(meta.ID, name)
		if !ok {
			continue
		}
		unit := "count"
		switch {
		case strings.HasSuffix(name, "_percent"):
			unit = "percent"
		case name == "weak_rssi":
			unit = "dB"
		case name == "grace_seconds":
			unit = "seconds"
		case name == "days":
			unit = "days"
		}
		out = append(out, Parameter{Name: name, Value: value, Unit: unit})
	}
	return out
}
