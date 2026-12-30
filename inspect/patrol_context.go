package inspect

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

// Use the same authorization and generation as the evaluation. A manual replay
// never discovers other collections. Scheduled pairs retain their own IDs.
func (r *Reader) patrolContext(ctx context.Context, current map[string]device.Device, q patrol.Query) (*patrol.Coverage, []environment.BatchSummary, error) {
	c := &patrol.Coverage{Unit: "台 AC", Selected: len(current)}
	if q.After != "" && !q.Scheduled {
		return c, nil, nil
	}
	runs, err := environment.ListScopedBatches(ctx, r.Path, r.ref(""), 32, func(d device.Device) bool {
		_, ok := current[cache.DeviceKey(d, d.Labels["view"])]
		return ok && r.permits(d)
	})
	if err != nil || len(runs) == 0 {
		return c, nil, err
	}
	last := runs[0]
	at, _ := time.Parse(time.RFC3339Nano, cmp.Or(last.Finished, last.Started))
	c.Latest = &patrol.Attempt{ID: last.ID, At: at, Members: last.Members, Failed: last.Failed}
	return c, runs, nil
}

func (r *Reader) addPatrolContext(ctx context.Context, p *patrol.Report, q patrol.Query, runs []environment.BatchSummary) error {
	c := p.ObservationCoverage
	if len(p.Gaps) > 0 || c.Latest.ID != p.After {
		c.NextAction = patrolRead("coverage", msgCheckCoverage, Query{})
		p.NextAction = patrolRead("controller.list", msgControllerRecords, Query{})
	}
	if q.Filtered {
		return ctx.Err()
	}
	ref, err := r.inventoryReference(ctx, runs, c.Selected, p.After, q.Now)
	if err != nil {
		return err
	}
	if ref != nil && q.Focus != "" {
		ref.Checks = slices.DeleteFunc(ref.Checks, func(g patrol.CheckSummary) bool {
			return !slices.Contains(patrolTopics(assess.RuleID(g.Rule)), q.Focus)
		})
	}
	c.Reference = ref
	return ctx.Err()
}

func (r *Reader) inventoryReference(ctx context.Context, runs []environment.BatchSummary, selected int, after string, now time.Time) (*patrol.Reference, error) {
	sample, err := r.selectAPInventory(ctx, runs, selected, now, func(ref *patrol.Reference) error {
		if ref.ID == after || r.Inspector == nil {
			return nil
		}
		return r.referenceChecks(ctx, ref)
	})
	if err != nil || sample == nil || len(sample.gaps) != 0 {
		return nil, err
	}
	return sample.ref, nil
}

type apInventory struct {
	ref          *patrol.Reference
	observations []ObservationRef
	gaps         []string
	list         apList
	view         wireless.TunnelView
}

// A batch header is only a candidate. Bound expensive replays even with
// lengthy histories. If none qualifies, retain only the latest attempt's
// evidence gaps. Never combine members from different attempts.
func (r *Reader) selectAPInventory(ctx context.Context, runs []environment.BatchSummary, selected int, now time.Time, check func(*patrol.Reference) error) (*apInventory, error) {
	var latest *apInventory
	attempts := 0
	for i, run := range runs {
		if run.Members != selected || !reference.MatchString(run.ID) {
			continue
		}
		if attempts == 3 {
			break
		}
		attempts++
		sample, err := r.apReference(ctx, run.ID, selected, now)
		if err == nil && len(sample.gaps) != 0 {
			if i == 0 {
				latest = sample
			}
			continue
		}
		if err == nil && check != nil {
			err = check(sample.ref)
		}
		// An unusable historical candidate must not erase current findings.
		// Reject the whole candidate, including any checks already computed.
		if errors.Is(err, environment.ErrReplayUnavailable) || errors.Is(err, environment.ErrUnattestedCommand) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return sample, ctx.Err()
	}
	return latest, ctx.Err()
}

func (r *Reader) apReference(ctx context.Context, id string, selected int, now time.Time) (*apInventory, error) {
	var list apList
	p, err := facts(ctx, r, Query{CollectionID: id, InventoryOnly: true, Limit: 1}, []evidence.Dimension{aps}, list.add)
	if err != nil {
		return nil, err
	}
	if p.Scope.Devices != selected || len(p.Observations) != selected {
		p.gap("partial_inventory")
	}
	var window sampleWindow
	for _, o := range p.Observations {
		switch {
		case !o.Status.Complete() || o.ID == "" || o.ObservedAt.IsZero():
			p.gap("incomplete_access_points")
			continue
		case o.Source != cache.SourceCollected:
			p.gap("collected_required")
		case o.ObservedAt.After(now):
			p.gap("future_observation")
		}
		window.add(o.ObservedAt)
	}
	if !window.first.IsZero() && !window.aligned() {
		p.gap("observation_time_mismatch")
	}
	ref := &patrol.Reference{ID: id, First: window.first, Last: window.last, Members: p.Scope.Devices, Unit: "AP"}
	sample := &apInventory{ref: ref, observations: p.Observations, gaps: p.Gaps}
	if len(p.Gaps) == 0 {
		sample.list = list
		sample.view = wireless.ReconcileTunnels(list.snapshots)
		totals := sample.view.Totals()
		ref.Observations, ref.Objects = totals.APRows, totals.APs
	}
	return sample, ctx.Err()
}

// Only re-evaluate the two registration checks on the historical inventory.
// Never contribute these matches to current failures, change or exit status.
func (r *Reader) referenceChecks(ctx context.Context, ref *patrol.Reference) error {
	rules, err := catalog()
	if err != nil {
		return err
	}
	for _, rule := range []assess.RuleID{health.RuleAPNotRunning, health.RuleDuplicateMAC} {
		if rule == health.RuleDuplicateMAC && ref.Members < 2 {
			continue
		}
		groups := make(riskGroups)
		base, err := r.risks(ctx, Query{CollectionID: ref.ID, Rule: string(rule), Confirmation: ConfirmationNeedsVerification}, groups)
		if err != nil {
			return err
		}
		for _, g := range groups.page(base).Rows {
			purpose := msgHistoricalAP
			if rule == health.RuleDuplicateMAC {
				purpose = msgHistoricalDuplicate
			}
			ref.Checks = append(ref.Checks, patrol.CheckSummary{Rule: g.Rule, Title: rules[rule].Title, Severity: g.Severity, Confirmation: g.Confirmation, Count: g.Count,
				Gaps:       base.Gaps,
				NextAction: patrolRead("risk.list", purpose, Query{CollectionID: ref.ID, Rule: g.Rule, Confirmation: g.Confirmation, Severity: g.Severity})})
		}
	}
	return nil
}

// Only constant operation names are routed. No display value, account, MAC,
// raw subject or host name can become a suggested argument.
func patrolRead(name, purpose string, q Query) *patrol.NextAction {
	if ValidateQuery(name, q) != nil {
		return nil
	}
	args := map[string]string{}
	for k, v := range map[string]string{"collection_id": q.CollectionID, "before": q.Before, "after": q.After, "rule": q.Rule, "device_key": q.DeviceKey, "ap_key": q.APKey, "confirmation": q.Confirmation, "severity": q.Severity} {
		if v != "" {
			args[k] = v
		}
	}
	route := strings.Split(name, ".")
	if len(route) > 1 {
		route = append([]string{"inspect"}, route...)
	}
	return &patrol.NextAction{Operation: "wireless." + name, Purpose: purpose, Arguments: args, Route: route}
}

func patrolReview(p *patrol.Report, obj ObjectRef, item patrol.Item, a, b evaluation) *patrol.NextAction {
	if p.Before != "" && !a.reviewed && !b.reviewed && p.Comparable && item.Change != "incomparable" {
		return patrolRead("risk.compare", msgCompareSaved, Query{Before: p.Before, After: p.After, Rule: item.Rule})
	}
	if item.Status != "fail" || !slices.Contains(b.keys, obj.DeviceKey) {
		return nil
	}
	q := Query{CollectionID: p.After, Rule: item.Rule}
	switch assess.RuleID(item.Rule) {
	case health.RuleAPNotRunning:
		if obj.APKey != "" {
			return patrolRead("ap.peers", msgVerifyPeer, Query{CollectionID: p.After, DeviceKey: obj.DeviceKey, APKey: obj.APKey})
		}
	case health.RuleDuplicateMAC:
		// A controller filter would discard the other end of the claim.
	case health.RulePingPong:
		return nil
	default:
		q.DeviceKey = obj.DeviceKey
		if health.AppliesToAP(assess.RuleID(item.Rule)) {
			q.APKey = obj.APKey
		}
	}
	return patrolRead("risk.list", msgReviewRule, q)
}
