package h3c_test

import (
	"strings"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

const policyBase = `#
wlan ap-group floor
 ap AP1
 radio 5g
  channel band-width 80
  max-power 15
  radio enable
 ap-model M
  radio 1
   channel 44
   sacp anti-sticky enable rssi 25 interval 5
   option client reject enable rssi 30
   option roam-navigation enable rssi 35
#
wlan ap AP1 model M
 radio 1
  `

func TestRadioSettingOverrides(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		line  string
		check func(wireless.RadioPolicy) bool
	}{
		{"channel auto lock", func(p wireless.RadioPolicy) bool { return p.ChannelAuto && p.Channel == 0 }},
		{"channel auto unlock", func(p wireless.RadioPolicy) bool { return p.ChannelAuto && p.Channel == 0 }},
		{"channel band-width 40 auto-switch", func(p wireless.RadioPolicy) bool { return p.BandwidthAuto && p.Bandwidth == 0 }},
		{"option client reject disable", func(p wireless.RadioPolicy) bool { return p.RejectDisabled && p.RejectRSSI == 0 }},
		{"option client reject enable", func(p wireless.RadioPolicy) bool { return p.RejectDefault && p.RejectRSSI == 0 }},
		{"option roam-navigation disable", func(p wireless.RadioPolicy) bool { return p.RoamNavigationDisabled && p.RoamNavigationRSSI == 0 }},
		{"sacp anti-sticky disable", func(p wireless.RadioPolicy) bool {
			return p.AntiStickyDisabled && !p.AntiSticky && p.AntiStickyRSSI == 0 && p.AntiStickyInterval == 0
		}},
		{"sacp anti-sticky enable interval 7 forced-logoff", func(p wireless.RadioPolicy) bool {
			return p.AntiStickyForced && p.AntiSticky && p.AntiStickyRSSI == 0 && p.AntiStickyInterval == 7
		}},
	} {
		s := reply(h3c.CommandConfiguration, policyBase+tc.line+"\n#\nreturn", "")
		c, ok := s.Config()
		if !ok || !s.Configuration.Status.Complete() {
			t.Errorf("valid %s lost", tc.line)
			continue
		}
		p := c.PolicyForBand("floor", "M", "AP1", 1, wireless.Band5G)
		if p.MaxPower != 15 || !tc.check(p) {
			t.Errorf("%s retained stale settings: %+v", tc.line, p)
		}
	}
}

func TestBrokenRadioDoesNotInherit(t *testing.T) {
	t.Parallel()
	for _, line := range []string{
		"channel 0", "channel 999", "max-power 999", "channel 36\n  channel auto", "channel auto unlock\n  channel 36", "channel auto unexpected", "channel", "channel -1",
		"channel band-width 42", "channel band-width 20 auto-switch", "max-power 0", "option client reject enable rssi 0",
		"sacp anti-sticky enable rssi 25\n  sacp anti-sticky disable",
		"sacp anti-sticky enable interval 0", "option roam-navigation disable\n  option roam-navigation enable rssi 25",
	} {
		s := reply(h3c.CommandConfiguration, policyBase+line+"\n#\nreturn", "")
		cfg, ok := s.Config()
		if !ok || s.Configuration.Status != evidence.StatusPartial || cfg.StaticBlacklist != nil {
			t.Errorf("invalid view accepted: %q", line)
			continue
		}
		if got := cfg.PolicyForBand("floor", "M", "AP1", 1, wireless.Band5G); got != (wireless.RadioPolicy{Invalid: true}) {
			t.Errorf("invalid view masked by parent: %q: %+v", line, got)
		}
		if strings.Contains(jsonText(t, s.Configuration.Issues), line) {
			t.Errorf("raw directive exposed: %q", line)
		}
	}
}

func TestInvalidGroupRadioScope(t *testing.T) {
	t.Parallel()
	raw := strings.Replace(policyBase, "channel 44", "channel invalid", 1) + "channel 36\n#\nreturn"
	s := reply(h3c.CommandConfiguration, raw, "")
	cfg, ok := s.Config()
	if !ok || s.Configuration.Status != evidence.StatusPartial {
		t.Fatal("bad group setting must lower coverage")
	}
	idx := cfg.RadioPolicies()
	if got := idx.Resolve("", "", "AP1", 1, wireless.Band5G); got.Issue != "invalid_radio_policy" || len(got.Sources) != 0 {
		t.Fatalf("invalid group hidden by AP: %+v", got)
	}
	if got := idx.Resolve("", "", "AP1", 2, wireless.Band5G); got.Issue != "" || got.Policy.MaxPower != 15 || got.Sources["max_power"] != "group_band" {
		t.Fatalf("unrelated group policy lost: %+v", got)
	}
}

func TestAntiStickySplitOptions(t *testing.T) {
	t.Parallel()
	const prefix = "sacp anti-sticky "
	for _, tc := range []struct {
		name, directives string
		enabled, invalid bool
		rssi, interval   int
	}{
		{name: "standalone interval", directives: "interval 2", interval: 2},
		{name: "threshold alone", directives: "rssi 25", rssi: 25},
		{name: "interval before switch", directives: "interval 2;enable", enabled: true, interval: 2},
		{name: "interval after switch", directives: "enable rssi 25;interval 2", enabled: true, rssi: 25, interval: 2},
		{name: "independent threshold", directives: "rssi 30;enable interval 5", enabled: true, rssi: 30, interval: 5},
		{name: "duplicate", directives: "interval 2;interval 2", invalid: true},
		{name: "conflict", directives: "interval 2;enable interval 5", invalid: true},
		{name: "conflicting threshold", directives: "enable rssi 25;rssi 40", invalid: true},
		{name: "out of range", directives: "interval 11", invalid: true},
		{name: "zero", directives: "interval 0", invalid: true},
		{name: "trailing data", directives: "interval 2 extra", invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := policyBase + prefix + strings.ReplaceAll(tc.directives, ";", "\n  "+prefix) + "\n#\nreturn"
			s := reply(h3c.CommandConfiguration, body, "")
			cfg, ok := s.Config()
			if !ok || s.Configuration.Status.Complete() == tc.invalid {
				t.Fatal("unexpected parse state")
			}
			p := cfg.APs["AP1"].Radios[1]
			if p.Invalid != tc.invalid || p.AntiSticky != tc.enabled || p.AntiStickyRSSI != tc.rssi || p.AntiStickyInterval != tc.interval {
				t.Errorf("unexpected radio policy %+v", p)
			}
		})
	}
}

func TestAntiStickyIndependentInheritance(t *testing.T) {
	t.Parallel()
	raw := policyBase + "sacp anti-sticky interval 2\n#\nreturn"
	s := reply(h3c.CommandConfiguration, raw, "")
	cfg, _ := s.Config()
	p := cfg.RadioPolicies().Resolve("", "", "AP1", 1, wireless.Band5G)
	if p.Issue != "" || !p.Policy.AntiSticky || p.Policy.AntiStickyRSSI != 25 || p.Policy.AntiStickyInterval != 2 ||
		p.Sources["anti_sticky_interval"] != "ap" || p.Sources["anti_sticky_rssi"] != "group_model" {
		t.Errorf("lost independent settings %+v", p)
	}
}
