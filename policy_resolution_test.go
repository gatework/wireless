package wireless_test

import (
	"encoding/json"
	"maps"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/gatework/wireless"
)

func policyConfig() *wireless.Configuration {
	return &wireless.Configuration{Groups: map[string]wireless.APGroup{
		"PRIVATE_GROUP": {APs: []string{"PRIVATE_AP"},
			Bands:  map[wireless.Band]wireless.RadioPolicy{wireless.Band5G: {Enabled: new(true), Bandwidth: 80, Channel: 40, MaxPower: 16, AntiSticky: true, AntiStickyRSSI: 40, AntiStickyInterval: 5}},
			Models: map[string]map[int]wireless.RadioPolicy{"PRIVATE_MODEL": {1: {Channel: 44, MaxPower: 14}, 2: {Invalid: true}}}},
	}, APs: map[string]wireless.APConfig{"PRIVATE_AP": {Model: "PRIVATE_MODEL", Radios: map[int]wireless.RadioPolicy{
		1: {ChannelAuto: true, AntiStickyDisabled: true}, 2: {Channel: 36},
	}}}}
}

func TestResolvedRadioPolicy(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	idx := cfg.RadioPolicies()
	group, model, issue := idx.Binding("", "", "PRIVATE_AP")
	if group != "PRIVATE_GROUP" || model != "PRIVATE_MODEL" || issue != "" {
		t.Fatal("configured AP did not resolve")
	}
	r := idx.Resolve("", "", "PRIVATE_AP", 1, wireless.Band5G)
	expected := map[string]string{"enabled": "group_band", "bandwidth": "group_band", "max_power": "group_model", "channel": "ap", "anti_sticky": "ap"}
	p := r.Policy
	if r.Issue != "" || !maps.Equal(r.Sources, expected) || p.Enabled == nil || !*p.Enabled || p.MaxPower != 14 || p.Channel != 0 || !p.ChannelAuto || p.Bandwidth != 80 || !p.AntiStickyDisabled || p.AntiSticky || p.AntiStickyRSSI != 0 || p.AntiStickyInterval != 0 {
		t.Fatalf("bad precedence: %+v", r)
	}
	raw, err := json.Marshal(r)
	if err != nil || strings.Contains(string(raw), "PRIVATE_") {
		t.Fatal("resolution must contain no controller labels", err)
	}
	*p.Enabled = false
	r.Sources["enabled"] = "test"
	again := idx.Resolve("", "", "PRIVATE_AP", 1, wireless.Band5G)
	if !*again.Policy.Enabled || !maps.Equal(again.Sources, expected) {
		t.Fatal("caller mutated configuration")
	}
}

func TestRadioPolicyRejectsUnverifiedScope(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	idx := cfg.RadioPolicies()
	check := func(p wireless.ResolvedRadioPolicy, want string) {
		t.Helper()
		if p.Issue != want || len(p.Sources) != 0 || p.Policy != (wireless.RadioPolicy{}) {
			t.Errorf("expected %s without settings, got %+v", want, p)
		}
	}
	check(idx.Resolve("elsewhere", "", "PRIVATE_AP", 1, wireless.Band5G), "ap_group_mismatch")
	check(idx.Resolve("", "different", "PRIVATE_AP", 1, wireless.Band5G), "ap_model_mismatch")
	check(idx.Resolve("", "", "PRIVATE_AP", 1, wireless.BandUnset), "unknown_radio_band")
	check(idx.Resolve("PRIVATE_GROUP", "", "other", 1, wireless.Band5G), "unknown_ap_model")
	check(idx.Resolve("", "", "PRIVATE_AP", 2, wireless.Band5G), "invalid_radio_policy")
	check(idx.Resolve("", "", "PRIVATE_AP", 0, wireless.Band5G), "invalid_radio_id")
	check(idx.Resolve("", "", "other", 1, wireless.Band5G), "missing_radio_policy")
	check(idx.Resolve("", "", "", 1, wireless.Band5G), "missing_ap")
	check((*wireless.Configuration)(nil).RadioPolicies().Resolve("", "", "ap", 1, wireless.Band5G), "configuration_missing")
	cfg.Groups["another"] = wireless.APGroup{APs: []string{"PRIVATE_AP"}}
	check(cfg.RadioPolicies().Resolve("PRIVATE_GROUP", "", "PRIVATE_AP", 1, wireless.Band5G), "ambiguous_ap_group")
}

func TestRadioPolicyMergeRestoresExplicitValues(t *testing.T) {
	t.Parallel()
	old := wireless.RadioPolicy{ChannelAuto: true, BandwidthAuto: true, RejectDisabled: true, RoamNavigationDisabled: true, AntiStickyDisabled: true}
	overrides := wireless.RadioPolicy{Channel: 48, Bandwidth: 40, RejectRSSI: 25, RoamNavigationRSSI: 27, AntiSticky: true, AntiStickyRSSI: 30}
	if got := old.Merge(overrides); got != overrides {
		t.Fatalf("previous modes leaked: %+v", got)
	}
	if got := overrides.Merge(old); got != old {
		t.Fatalf("inherited values survived: %+v", got)
	}
	invalid := wireless.RadioPolicy{Invalid: true}
	if old.Merge(invalid) != invalid || invalid.Merge(overrides) != invalid {
		t.Fatal("invalid radio view inherited or supplied values")
	}
}

func TestRadioPoliciesForMatchesBatch(t *testing.T) {
	t.Parallel()
	cfg := policyConfig()
	const ap = "PRIVATE_AP"
	for _, scenario := range []string{"member", "ambiguous", "unlisted"} {
		switch scenario {
		case "ambiguous":
			cfg.Groups["other"] = wireless.APGroup{APs: []string{ap}}
		case "unlisted":
			cfg.Groups = nil
		}
		one, all := cfg.RadioPoliciesFor(ap), cfg.RadioPolicies()
		for _, group := range []string{"", "PRIVATE_GROUP", "elsewhere"} {
			got := one.Resolve(group, "", ap, 1, wireless.Band5G)
			want := all.Resolve(group, "", ap, 1, wireless.Band5G)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s group=%q: one %+v, all %+v", scenario, group, got, want)
			}
		}
		if got := one.Resolve("", "", "elsewhere", 1, wireless.Band5G); got.Issue != "ap_scope_mismatch" || len(got.Sources) != 0 {
			t.Fatal("targeted index reused for another AP")
		}
	}
}

func BenchmarkRadioPolicyResolution(b *testing.B) {
	cfg := &wireless.Configuration{Groups: map[string]wireless.APGroup{}}
	for n := range 100 {
		g := wireless.APGroup{Bands: map[wireless.Band]wireless.RadioPolicy{wireless.Band5G: {Channel: 44}}}
		for i := range 100 {
			g.APs = append(g.APs, "ap"+strconv.Itoa(n*100+i))
		}
		cfg.Groups["g"+strconv.Itoa(n)] = g
	}
	b.Run("scan", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if cfg.PolicyForBand("", "", "ap9999", 1, wireless.Band5G).Channel != 44 {
				b.Fatal("missing channel")
			}
		}
	})
	b.Run("build_index_and_resolve", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if cfg.RadioPolicies().Resolve("", "", "ap9999", 1, wireless.Band5G).Policy.Channel != 44 {
				b.Fatal("missing channel")
			}
		}
	})
	b.Run("scope_and_resolve", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if cfg.RadioPoliciesFor("ap9999").Resolve("", "", "ap9999", 1, wireless.Band5G).Policy.Channel != 44 {
				b.Fatal("missing channel")
			}
		}
	})
	b.Run("indexed_with_sources", func(b *testing.B) {
		idx := cfg.RadioPolicies()
		b.ReportAllocs()
		for b.Loop() {
			if idx.Resolve("", "", "ap9999", 1, wireless.Band5G).Policy.Channel != 44 {
				b.Fatal("missing channel")
			}
		}
	})
}
