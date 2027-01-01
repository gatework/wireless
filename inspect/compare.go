package inspect

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless/health"
)

type evaluation struct {
	sites             map[string]string
	registrationsByAP map[string]bool
	names             map[string]string
	reviewed          bool
	incomplete        bool
	samples           map[string]map[evidence.Dimension]time.Time
	hardware          map[string]hardware
	keys              []string
	rows              []assess.Observation
	fleet             bool
	refs              map[string]ObservationRef
}

func (r *Reader) evaluation(ctx context.Context, id string, q Query, rules map[assess.RuleID]assess.Meta) (evaluation, error) {
	return r.readEvaluation(ctx, id, q, rules, false)
}

func (r *Reader) readEvaluation(ctx context.Context, id string, q Query, rules map[assess.RuleID]assess.Meta, review bool) (evaluation, error) {
	var e evaluation
	keys, err := r.members(ctx, id, q.DeviceKey)
	if err != nil {
		return e, err
	}
	e.keys = keys
	rows, err := environment.OutcomesFor(ctx, r.Path, r.ref(id), keys)
	// With membership already authorized, no saved outcomes in that scope
	// is a regular collection. An explicitly empty or ambiguous evaluation
	// must not be replaced by a new policy decision.
	e.reviewed = review && r.Inspector != nil && errors.Is(err, environment.ErrReplayUnavailable) && !errors.Is(err, environment.ErrEvaluationRequired)
	if err != nil && !e.reviewed {
		return e, err
	}
	e.initEvidence(review)
	claims := map[wireless.MAC]int{}
	byDevice := ruleOutcomesByDevice(rows, q.Rule, rules)
	if q.Rule == "" || q.Rule == string(health.RuleDuplicateMAC) {
		e.fleet, err = r.fleetScope(ctx, id, len(keys))
		if err != nil {
			return e, err
		}
	}
	dims := ruleDimensions(q.Rule, rules)
	var window sampleWindow
	var sweeps, inventories []*sweep

	for _, key := range keys {
		s, err := r.load(ctx, id, key, dims, collected)
		if err != nil {
			return e, err
		}
		if s.verified(clients) {
			window.add(s.refs[clients].ObservedAt)
		} else {
			e.fleet = false
		}
		e.record(s, claims)
		if review {
			e.sites[key] = s.site
			if len(keys) > 1 {
				inventories = append(inventories, s.identityInventory())
			}
		}
		if len(s.gaps) > 0 {
			e.incomplete = true
		}
		if e.reviewed {
			s.discardIncomplete()
			sweeps = append(sweeps, s)
			continue
		}
		e.restore(s, byDevice[key], rules)
	}
	if len(inventories) > 1 {
		e.indexRegistrations(inventories)
	}
	e.fleet = e.fleet && window.aligned()
	if e.reviewed {
		if err := r.review(ctx, &e, sweeps, rules); err != nil {
			return evaluation{}, err
		}
	}
	if e.fleet {
		e.verifyClaims(claims)
	}
	return e, ctx.Err()
}

func (e *evaluation) restore(s *sweep, rows []assess.Observation, rules map[assess.RuleID]assess.Meta) {
	if len(rows) == 0 {
		e.incomplete = true
		return
	}
	s.discardIncomplete()
	subjects := health.NewSubjects(s.snapshot)
	for _, row := range rows {
		meta := rules[assess.RuleID(row.Rule)]
		ref, ok := s.original(meta)
		if !ok || ref.ID != row.ObservationID || !ref.ObservedAt.Equal(row.ObservedAt) ||
			((row.Status == "pass" || row.Status == "fail") && !subjects.Supports(meta.ID, row.Subject, row.Status)) {
			row.ObservationID = ""
			row.Status = "incomplete"
		} else {
			e.refs[ref.ID] = ref
		}
		e.rows = append(e.rows, row)
	}
}

// Keep only the verified provenance needed across sweeps. The original
// snapshots, including configuration and station tables, can be discarded.
func (e *evaluation) record(s *sweep, claims map[wireless.MAC]int) {
	times := make(map[evidence.Dimension]time.Time, len(s.refs))
	for d, ref := range s.refs {
		if s.verified(d) && ref.Source == cache.SourceCollected {
			times[d] = ref.ObservedAt
		}
	}
	e.samples[s.key] = times
	// A small count drift still permits reading individual facts. A
	// missing row can hide a competing hardware identifier, however.
	if s.verified(aps) && len(s.snapshot.AccessPoints.Issues) == 0 {
		e.recordHardware(s.key, s.snapshot.AccessPoints.Facts)
	}
	// Verified tables contain at most one row per station on this controller.
	if e.fleet && s.verified(clients) {
		for _, c := range s.snapshot.Clients.Facts {
			if !c.MAC.IsZero() {
				claims[c.MAC]++
			}
		}
	}
}

func (e *evaluation) verifyClaims(claims map[wireless.MAC]int) {
	for i := range e.rows {
		row := &e.rows[i]
		if row.Rule != string(health.RuleDuplicateMAC) || row.Status != "fail" {
			continue
		}
		mac, err := wireless.ParseMAC(object(row.DeviceKey, row.Subject).MAC)
		if err != nil || claims[mac] < 2 {
			row.Status, row.ObservationID = "incomplete", ""
		}
	}
}

func discontinuity(a, b evaluation, obj ObjectRef, meta assess.Meta) string {
	if meta.ID == health.RuleDuplicateMAC {
		for _, key := range a.keys {
			if !b.samples[key][clients].After(a.samples[key][clients]) {
				return "not_newer"
			}
		}
	} else {
		before, after := a.samples[obj.DeviceKey], b.samples[obj.DeviceKey]
		for _, d := range meta.Requires {
			if before[d].IsZero() || !after[d].After(before[d]) {
				return "not_newer"
			}
		}
		if d := health.Supplemental(meta.ID); d != "" {
			if before[d].IsZero() != after[d].IsZero() {
				return "evidence_changed"
			}
			if !before[d].IsZero() && !after[d].After(before[d]) {
				return "not_newer"
			}
		}
	}
	if obj.APKey == "" {
		return ""
	}
	return a.hardware[obj.APKey].discontinuity(b.hardware[obj.APKey])
}

// The writer saves the oldest required command as the decision's witness.
// A matching ID alone cannot establish the other tables or a physical object.
func (s *sweep) original(meta assess.Meta) (ObservationRef, bool) {
	var oldest ObservationRef
	var times sampleWindow
	for _, d := range meta.Requires {
		if d == health.DimensionFleetClients {
			continue
		}
		ref := s.refs[d]
		if !s.verified(d) || ref.Source != cache.SourceCollected {
			return ObservationRef{}, false
		}
		times.add(ref.ObservedAt)
		if oldest.ID == "" || ref.ObservedAt.Before(oldest.ObservedAt) {
			oldest = ref
		}
	}
	if d := health.Supplemental(meta.ID); d != "" && s.verified(d) {
		times.add(s.refs[d].ObservedAt)
	}
	return oldest, oldest.ID != "" && times.aligned()
}

func outcome(row *assess.Observation, refs map[string]ObservationRef, seen map[string]bool, p *Page[Transition]) *Outcome {
	if row == nil {
		return nil
	}
	if ref, ok := refs[row.ObservationID]; ok && !seen[ref.ID] {
		seen[ref.ID] = true
		p.Observations = append(p.Observations, ref)
	}
	o := &Outcome{ObservationID: row.ObservationID, ObservedAt: row.ObservedAt.UTC(), Status: "not_assessed"}
	switch row.Status {
	case "pass", "fail", "incomplete", "unobserved", "skipped", "failed", "disabled", "ambiguous":
		o.Status = row.Status
	}
	if _, err := assess.ParseSeverity(row.Severity); err == nil {
		o.Severity = row.Severity
	}
	return o
}

// Compare projects private decisions only after object and policy comparison.
// It never exposes the internal subject path or the historical policy text.
func (r *Reader) Compare(ctx context.Context, q Query) (Page[Transition], error) {
	if err := ValidateQuery("risk.compare", q); err != nil {
		return Page[Transition]{}, err
	}
	return guarded(ctx, r, func(ctx context.Context) (Page[Transition], error) { return r.compare(ctx, q) })
}

func (r *Reader) compare(ctx context.Context, q Query) (Page[Transition], error) {
	p, err := newPage[Transition](r, q)
	if err != nil {
		return p, err
	}
	rules, err := catalog()
	if err != nil {
		return p, err
	}
	a, err := r.evaluation(ctx, q.Before, q, rules)
	if err != nil && !errors.Is(err, environment.ErrReplayUnavailable) {
		return p, err
	}
	if err != nil || q.Rule == "" && len(a.rows) == 0 {
		p.gap("before_assessment_unavailable")
	}
	b, err := r.evaluation(ctx, q.After, q, rules)
	if err != nil && !errors.Is(err, environment.ErrReplayUnavailable) {
		return p, err
	}
	if err != nil || q.Rule == "" && len(b.rows) == 0 {
		p.gap("after_assessment_unavailable")
	}
	if (q.Rule == "" || q.Rule == string(health.RuleAPNotRunning)) && slices.Equal(a.keys, b.keys) {
		alignRegistrations(a, b)
	}
	return transitions(ctx, p, q, a, b, rules)
}

func transitions(ctx context.Context, p Page[Transition], q Query, a, b evaluation, rules map[assess.RuleID]assess.Meta) (Page[Transition], error) {
	if q.Rule != "" && (len(a.rows) == 0 || len(b.rows) == 0) {
		p.gap("not_assessed_" + q.Rule)
	}
	if q.Rule == string(health.RuleDuplicateMAC) && (!a.fleet || !b.fleet) {
		p.gap("fleet_scope_required")
	}
	same := slices.Equal(a.keys, b.keys)
	p.Scope.Devices = len(a.keys)
	if !same {
		p.gap("scope_changed")
		union := slices.Concat(a.keys, b.keys)
		slices.Sort(union)
		p.Scope.Devices = len(slices.Compact(union))
	}
	seen := map[string]bool{}
	for _, t := range assess.Compare(a.rows, b.rows) {
		if err := ctx.Err(); err != nil {
			return Page[Transition]{}, err
		}
		row := t.Before
		if row == nil {
			row = t.After
		}
		// Stored duplicate-MAC decisions depend on other members. Their scope
		// cannot be inferred from an individual private outcome.
		if row.Rule == string(health.RuleDuplicateMAC) && (!a.fleet || !b.fleet) {
			p.gap("fleet_scope_required")
			continue
		}
		if !p.take() {
			continue
		}
		obj := object(row.DeviceKey, row.Subject)
		if !same {
			t.State, t.Reason = "incomparable", "scope_changed"
		} else if t.State != "incomparable" {
			if reason := discontinuity(a, b, obj, rules[assess.RuleID(row.Rule)]); reason != "" {
				t.State, t.Reason = "incomparable", reason
			}
		}
		p.Rows = append(p.Rows, Transition{Object: obj, Rule: row.Rule, State: t.State, Reason: t.Reason,
			Before: outcome(t.Before, a.refs, seen, &p), After: outcome(t.After, b.refs, seen, &p)})
	}
	return p, ctx.Err()
}

func ruleOutcomesByDevice(rows []assess.Observation, rule string, rules map[assess.RuleID]assess.Meta) map[string][]assess.Observation {
	byDevice := map[string][]assess.Observation{}
	for _, row := range rows {
		if _, ok := rules[assess.RuleID(row.Rule)]; ok && (rule == "" || row.Rule == rule) {
			byDevice[row.DeviceKey] = append(byDevice[row.DeviceKey], row)
		}
	}
	return byDevice
}

func (e *evaluation) initEvidence(review bool) {
	e.refs = map[string]ObservationRef{}
	e.samples = make(map[string]map[evidence.Dimension]time.Time, len(e.keys))
	e.hardware = map[string]hardware{}
	if review {
		e.names = map[string]string{}
		e.sites = map[string]string{}
	}
}
