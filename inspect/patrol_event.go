package inspect

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless"
)

// Only retain the hardware fields needed to reconcile controllers. Never
// retain all station, radio or configuration tables just to group findings.
func (s *sweep) identityInventory() *sweep {
	snap := &wireless.Snapshot{Controller: s.snapshot.Controller, AccessPoints: s.snapshot.AccessPoints}
	snap.AccessPoints.Facts = slices.Clone(snap.AccessPoints.Facts)
	inventory := &sweep{key: s.key, snapshot: snap, refs: s.refs, gaps: s.gaps}
	inventory.retainAPIdentity()
	return inventory
}

func (e *evaluation) indexRegistrations(inventories []*sweep) {
	shared := patrolAPRegistrations(inventories)
	e.registrationsByAP = make(map[string]bool, len(shared))
	for _, s := range inventories {
		for j := range s.snapshot.AccessPoints.Facts {
			ap := &s.snapshot.AccessPoints.Facts[j]
			if paired, ok := shared[ap]; ok {
				e.registrationsByAP[APKey(s.key, ap.Name)] = paired
			}
		}
	}
}

func (e *evaluation) bindPatrolEvent(i *patrol.Item, q patrol.Query, obj ObjectRef, t assess.Transition, gap string) {
	if obj.DeviceKey == "" {
		return
	}
	link := &patrol.Correlation{Device: obj.DeviceKey, Site: e.sites[obj.DeviceKey], Recorded: q.Scheduled || !e.reviewed, Unverified: gap != ""}
	if t.After != nil && t.After.ObservationID != "" {
		i.ObservedAt = t.After.ObservedAt
	} else {
		i.Unobserved = true
	}
	if t.Before != nil && t.Before.Status == "fail" && t.Before.ObservationID != "" {
		link.Previous = t.Before.ObservedAt
	}
	switch {
	case obj.APKey != "":
		id, ok := e.hardware[obj.APKey]
		paired, competing := e.registrationsByAP[obj.APKey]
		if !ok || id.ambiguous || competing && !paired || id.serial == "" && id.mac.IsZero() {
			return
		}
		hardware := "serial/" + id.serial
		if id.serial == "" {
			hardware = "mac/" + id.mac.String()
		}
		// A rule applies to one registration. Only attested peers can
		// share a physical group across controllers. A name is never a key.
		link.Stable = obj.DeviceKey + "/ap/" + hardware + "/radio/" + strconv.Itoa(obj.RadioID)
		link.Object = obj.DeviceKey + "/" + hardware
		if paired {
			link.Object = "paired/" + hardware
		}
		if !id.mac.IsZero() && gap == "" && i.Status == "fail" {
			link.Endpoint = id.mac.String()
		}
	case obj.Kind == "controller":
		link.Stable = obj.DeviceKey
	case obj.ObjectKey != "":
		link.Stable = obj.DeviceKey + "/" + obj.ObjectKey
	default:
		return
	}
	i.Correlation = link
}

// Configuration is a current expectation, not a remembered judgment about
// earlier intent. Never synthesize a resolved transition after it changes.
func (r *Reader) addExpectationFindings(p *patrol.Report, row Redundancy, action *patrol.NextAction, q patrol.Query) {
	if len(row.Expectations) == 0 {
		return
	}
	devices := r.current("")
	for _, check := range row.Expectations {
		if len(check.DeviceKeys) == 0 {
			continue
		}
		p.Checked++
		if check.Verdict == "match" || check.Verdict == "not_applicable" {
			continue
		}
		keys := slices.Sorted(slices.Values(check.DeviceKeys))
		labels := slices.Clone(keys)
		if !q.Assistant {
			for idx, key := range keys {
				d := devices[key]
				labels[idx] = term.SingleLine(cmp.Or(d.Name, d.ID, key))
			}
		}
		i := patrol.Item{
			Rule: "redundancy.expectation", Topics: []string{"redundancy"}, Status: "unknown", Severity: "info", Change: "incomparable",
			ObservedAt: row.First, Reason: check.Reason, Subject: strings.Join(labels, " / "), Summary: msgExpectationUnverified,
			Evidence: slices.Clone(check.EvidenceRefs), Next: "wireless.redundancy", NextAction: action,
			Correlation: &patrol.Correlation{Stable: check.Mode + "/" + strings.Join(keys, "/"), Recorded: q.Scheduled, Unverified: check.Verdict != "mismatch"},
		}
		if check.Verdict == "mismatch" {
			i.Status, i.Severity, i.Confirmation = "fail", "high", ConfirmationNeedsVerification
			i.Summary = msgExpectationMismatch
		}
		p.Items = append(p.Items, i)
	}
}
