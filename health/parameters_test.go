package health_test

import (
	"encoding/json"
	"errors"
	"math"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless/health"
)

func TestInspectorFreezesThresholds(t *testing.T) {
	t.Parallel()
	const id = health.RuleAPEchoLoss
	for _, n := range []any{500, int64(500), uint64(500), float64(500)} {
		overrides := map[string]any{"min_requests": n}
		p := assess.Policy{Rules: map[assess.RuleID]assess.RulePolicy{id: {Params: overrides}}}
		in, err := health.New(p, nil, options())
		if err != nil {
			t.Fatal(err)
		}
		version := in.PolicyID(id)
		overrides["min_requests"] = 100
		if version == "" || in.PolicyID(id) != version || in.PolicyID("unknown") != "" {
			t.Fatal("policy identity was not stable")
		}
		if v, ok := in.NumericParam(id, "min_requests"); !ok || v != 500 {
			t.Fatalf("override got %v, %t", v, ok)
		}
		if v, ok := in.NumericParam(id, "max_loss_percent"); !ok || v != 1 {
			t.Fatalf("default got %v, %t", v, ok)
		}
		if _, ok := in.NumericParam(id, "unknown"); ok {
			t.Fatal("unknown parameter got a threshold")
		}
	}
}

func TestThresholdRanges(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id      assess.RuleID
		name    string
		value   any
		invalid bool
	}{
		{health.RuleRadioBusy, "busy_percent", 101, false},
		{health.RuleRadioBusy, "busy_percent", -1, true},
		{health.RuleLicenseLow, "min_remaining", uint64(math.MaxUint64), true},
		{health.RuleClientNoIPv4, "grace_seconds", int64(math.MaxInt64/1_000_000_000) + 1, true},
		{health.RuleRecentConflicts, "days", int64(math.MaxInt64/86400) + 1, true},
	} {
		p := assess.Policy{Rules: map[assess.RuleID]assess.RulePolicy{tc.id: {Params: map[string]any{tc.name: tc.value}}}}
		_, err := health.New(p, nil, options())
		if tc.invalid && !errors.Is(err, assess.ErrInvalid) || !tc.invalid && err != nil {
			t.Errorf("%s: invalid=%v, error=%v", tc.name, tc.invalid, err)
		}
	}
}

func TestPolicyIdentityVersions(t *testing.T) {
	t.Parallel()
	opts := options()
	in, err := health.New(assess.Policy{}, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := health.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range catalog.Metas() {
		defaults := map[string]any{}
		for _, p := range m.Params {
			defaults[p.Name()] = p.DefaultValue()
		}
		version := "wireless/health/v2"
		switch m.ID {
		case health.RuleClientNoIPv4, health.RuleLegacySecurity, health.RuleSharedKeyOnly, health.RuleRecentConflicts:
			version = "wireless/health/v1"
		case health.RuleCochannel, health.RuleBandImbalance:
			version = "wireless/health/v4"
		case health.RuleRadioDown, health.RuleRadioBusy, health.RulePoorQualityShare, health.RuleStickyClients, health.RulePolicyConflict, health.RuleClientNoSession, health.RuleDuplicateMAC, health.RulePingPong:
			version = "wireless/health/v3"
		}
		identity := []any{version, m.ID, m.Severity, m.Requires, defaults, false, assess.RulePolicy{}}
		switch m.ID {
		case health.RulePoorQualityShare:
			identity = append(identity, opts.Quality)
		case health.RuleStickyClients, health.RulePingPong, health.RuleCoverageHole:
			identity = append(identity, opts.Roaming)
		}
		b, err := json.Marshal(identity)
		if err != nil {
			t.Fatal(err)
		}
		if got := in.PolicyID(m.ID); got != string(evidence.DigestOf(b)) {
			t.Errorf("unexpected policy version for %s, want %s", m.ID, version)
		}
	}
}
