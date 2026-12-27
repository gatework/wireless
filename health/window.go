package health

import (
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

// Supplemental identifies an optional table that can change a rule's
// interpretation. The BSS can resolve a service template and the AC
// configuration can supply the clock zone for yearless conflict dates.
func Supplemental(id assess.RuleID) evidence.Dimension {
	switch id {
	case RuleClientNoSession:
		return wireless.DimensionBSS
	case RuleRecentConflicts:
		return wireless.DimensionConfiguration
	default:
		return ""
	}
}

// check leaves coverage, cancellation and policy decisions to the engine.
// Only a witnessed rule that would otherwise run needs a time check.
func check(meta assess.Meta, evaluate func(assess.Input[Controller]) []assess.Finding) assess.Rule[Controller] {
	if meta.ID == RuleDuplicateMAC || len(meta.Requires) < 2 && Supplemental(meta.ID) == "" {
		return assess.Check(meta, evaluate)
	}
	return assess.Check(meta, func(in assess.Input[Controller]) []assess.Finding {
		o := in.Model.observed[meta.ID]
		if o != nil && o.witnessed && !aligned(in.Model.Snapshot, meta) {
			o.timeMismatch = true
			return nil
		}
		return evaluate(in)
	})
}

// The widest separation matters. Comparing every table to a client table
// in the middle of the interval could allow a span of up to an hour.
func aligned(s *wireless.Snapshot, meta assess.Meta) bool {
	var window observationWindow
	if extra := Supplemental(meta.ID); extra != "" {
		if status, _, _ := s.Observed(extra); status.Complete() {
			if !window.include(observedAt(s, extra)) {
				return false
			}
		} else if len(meta.Requires) == 1 {
			return true
		}
	}
	for _, dim := range meta.Requires {
		if !window.include(observedAt(s, dim)) {
			return false
		}
	}
	return true
}

type observationWindow struct{ first, last time.Time }

func (w *observationWindow) include(at time.Time) bool {
	if at.IsZero() {
		return false
	}
	if w.first.IsZero() || at.Before(w.first) {
		w.first = at
	}
	if at.After(w.last) {
		w.last = at
	}
	return wireless.SessionTimeVerified(w.first, w.last)
}

func observedAt(s *wireless.Snapshot, dim evidence.Dimension) time.Time {
	switch dim {
	case wireless.DimensionClients:
		return s.Clients.ObservedAt
	case wireless.DimensionAccessPoints:
		return s.AccessPoints.ObservedAt
	case wireless.DimensionConfiguration:
		return s.Configuration.ObservedAt
	case wireless.DimensionBSS:
		return s.BSS.ObservedAt
	case wireless.DimensionDot1X:
		return s.Dot1X.ObservedAt
	case wireless.DimensionMAC:
		return s.MAC.ObservedAt
	case wireless.DimensionConflicts:
		return s.Conflicts.ObservedAt
	case wireless.DimensionBlocked:
		return s.Blocked.ObservedAt
	default:
		return time.Time{}
	}
}
