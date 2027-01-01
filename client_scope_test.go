package wireless_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

func TestClientCoverage(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	scope := wireless.ClientScope{Expected: map[string]bool{"a": true, "b": true}, NotBefore: now.Add(-10 * time.Minute), NotAfter: now}
	a := wireless.AssociationController{DeviceKey: "a", Status: evidence.StatusComplete, ObservedAt: now}
	b := a
	b.DeviceKey, b.ObservedAt = "b", scope.NotBefore
	replacement, failed, reused, old, future, skew := b, b, b, b, b, b
	replacement.DeviceKey = "c"
	failed.Failure = "unreachable"
	reused.ClientGap = "client_source_unverified"
	old.ObservedAt = scope.NotBefore.Add(-time.Nanosecond)
	future.ObservedAt = now.Add(time.Nanosecond)
	skew.ObservedAt = now.Add(-31 * time.Minute)
	batch := wireless.ClientScope{}
	type rows = []wireless.AssociationController
	for _, tc := range []struct {
		name               string
		scope              wireless.ClientScope
		rows               rows
		observed, verified int
		complete           bool
	}{
		{"both", scope, rows{b, a}, 2, 2, true},
		{"missing", scope, rows{a}, 1, 1, false},
		{"same count other identity", scope, rows{a, replacement}, 1, 1, false},
		{"duplicate", scope, rows{a, a}, 1, 1, false},
		{"extra", scope, rows{a, b, replacement}, 2, 2, false},
		{"failed", scope, rows{a, failed}, 2, 1, false},
		{"reused", scope, rows{a, reused}, 2, 1, false},
		{"expired peer", scope, rows{a, old}, 2, 1, false},
		{"future peer", scope, rows{a, future}, 2, 1, false},
		{"no targets", wireless.ClientScope{Expected: map[string]bool{}}, rows{a}, 0, 0, false},
		{"inventory unavailable", wireless.ClientScope{Unavailable: true}, rows{a}, 0, 0, false},
		{"historical", batch, rows{a, old}, 2, 2, true},
		{"historical skew", batch, rows{a, skew}, 2, 2, false},
		{"historical failed", batch, rows{a, failed}, 2, 1, false},
		{"empty batch", batch, nil, 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := wireless.AssociationReport{Scope: tc.scope, Controllers: tc.rows}
			c := r.ClientCoverage()
			if c.Observed != tc.observed || c.Verified != tc.verified || c.Complete != tc.complete || r.ClientScopeComplete() != tc.complete {
				t.Fatalf("unexpected client coverage: %+v", c)
			}
		})
	}
}
