package wireless

import (
	"slices"
	"time"
)

// ClientScope binds the query to the authorized controller keys and the
// observation window. The zero value replays only the original batch members,
// including failed receipts. An unavailable current inventory is never a replay.
type ClientScope struct {
	Expected            map[string]bool
	NotBefore, NotAfter time.Time
	Unavailable         bool
}

// ClientCoverage describes selected controller receipts, never their identities.
// Observed counts expected members present in this batch, including failures.
// Verified additionally requires a usable, in-window client table.
type ClientCoverage struct {
	// Unverified carries authorized device keys for targeted offline follow-ups only.
	Unverified []string `json:"-"`
	// Comparable allows a positive conflict among observed members to
	// survive missing peers. Only Complete can establish uniqueness.
	Comparable bool   `json:"-"`
	Basis      string `json:"basis"`
	Expected   int    `json:"expected"`
	Observed   int    `json:"observed"`
	Verified   int    `json:"verified"`
	Complete   bool   `json:"complete"`
}

// ClientCoverage compares exact device identities before trusting a single
// candidate. A replacement, an extra member or an empty selection cannot
// certify uniqueness, even when the row counts appear to match.
func (r *AssociationReport) ClientCoverage() ClientCoverage {
	s := r.Scope
	if s.Unavailable {
		return ClientCoverage{Basis: "unavailable"}
	}
	coverage := ClientCoverage{Basis: "inventory", Expected: len(s.Expected)}
	if s.Expected == nil {
		coverage.Basis, coverage.Expected = "batch", len(r.Controllers)
	}
	var first, last time.Time
	seen := make(map[string]bool, len(r.Controllers))
	for _, c := range r.Controllers {
		if _, duplicate := seen[c.DeviceKey]; c.DeviceKey == "" || duplicate || s.Expected != nil && !s.Expected[c.DeviceKey] {
			continue
		}
		seen[c.DeviceKey] = false
		coverage.Observed++
		at := c.ObservedAt
		if !c.Status.Complete() || c.Failure != "" || c.ClientGap != "" || at.IsZero() ||
			at.Before(s.NotBefore) || !s.NotAfter.IsZero() && at.After(s.NotAfter) {
			continue
		}
		seen[c.DeviceKey] = true
		coverage.Verified++
		if first.IsZero() || at.Before(first) {
			first = at
		}
		if last.IsZero() || at.After(last) {
			last = at
		}
	}
	for key := range s.Expected {
		if !seen[key] {
			coverage.Unverified = append(coverage.Unverified, key)
		}
	}
	slices.Sort(coverage.Unverified)
	coverage.Comparable = coverage.Verified == len(r.Controllers) && SessionTimeVerified(first, last)
	coverage.Complete = coverage.Comparable && coverage.Verified == coverage.Expected
	return coverage
}

// ClientScopeComplete requires all expected client observations in one
// comparison window. A single public claim does not rule out other clients.
func (r *AssociationReport) ClientScopeComplete() bool {
	return r.ClientCoverage().Complete
}
