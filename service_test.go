package wireless_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
)

const privateTemplate = "PRIVATE_office"

func serviceController() *wireless.Snapshot {
	s := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.1"}, time.Unix(1000, 0))
	s.BSS = observation(wireless.DimensionBSS, wireless.BSS{
		APName: "PRIVATE_ap", RadioID: 1, BSSID: mac("0200-5e00-0001"), Template: privateTemplate,
		SSID: "PRIVATE_WLAN", VLAN: 20, AKM: "802.1x", UserAuth: "802.1x",
	})
	s.AccessPoints = observation(wireless.DimensionAccessPoints, wireless.AccessPoint{
		Name: "PRIVATE_ap", Group: "north", Model: "W1", Radios: []wireless.Radio{{ID: 1, Type: "802.11ax(5GHz)", Channel: 36}},
	})
	s.Configuration = observation(wireless.DimensionConfiguration, wireless.Configuration{
		Templates: map[string]wireless.ServiceTemplate{
			privateTemplate: {
				Name: privateTemplate, SSID: "PRIVATE_WLAN", VLAN: 20,
				Enabled: true, AKM: "dot1x", ClientSecurity: "dot1x", Dot1XDomain: "PRIVATE_users",
			},
			"other": {Name: "other", SSID: "PRIVATE_WLAN", Enabled: true, VLAN: 10},
		},
		Domains: map[string]wireless.Domain{
			"PRIVATE_users": {Name: "PRIVATE_users", Authentication: map[string]string{"lan-access": "PRIVATE_rad"}},
		},
		Radius: map[string]wireless.RadiusScheme{
			"PRIVATE_rad": {Name: "PRIVATE_rad", Authentication: []string{"192.0.2.5"}},
		},
	})
	return s
}

func assertServicePublic(t *testing.T, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"PRIVATE_", "192.0.2.", "0200-5e", "02:00:5e", "02005e"} {
		if strings.Contains(string(data), marker) {
			t.Error("service data exposed")
		}
	}
}

func TestCompareService(t *testing.T) {
	t.Parallel()
	const rules = "service.enabled service.ssid service.vlan service.akm service.user_auth"
	s := serviceController()
	b := s.BSS.Facts[0]
	check := func(s *wireless.Snapshot, verdict string) {
		t.Helper()
		got := wireless.CompareService(s, b.BSSID)
		assertServicePublic(t, got)
		if got.Template != privateTemplate || len(got.Checks) != 5 {
			t.Fatalf("wrong template or rule count")
		}
		for i, name := range strings.Fields(rules) {
			if row := got.Checks[i]; row.Rule != name || row.Verdict != verdict || (row.Reason == "") != (verdict != "unknown") {
				t.Errorf("got %+v want %s %s", row, name, verdict)
			}
		}
	}
	other := serviceController()
	other.Controller.Host = "192.0.2.2"
	other.Configuration.Facts[0].Templates[privateTemplate] = wireless.ServiceTemplate{
		Name: privateTemplate, Disabled: true, SSID: "PRIVATE_wlan", VLAN: 30, AKM: "psk", ClientSecurity: "mac",
	}
	check(s, "match")
	check(other, "mismatch")
	check(s, "match")
	other.Configuration.Facts[0].Templates[privateTemplate] = wireless.ServiceTemplate{
		Name: privateTemplate, VLAN: 4095, AKM: "PRIVATE_unknown", ClientSecurity: "PRIVATE_unknown",
	}
	check(other, "unknown")
}

func TestCompareServiceRejectsUnverifiedEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, reason string
		edit         func(*wireless.Snapshot)
	}{
		{"partial", "bss_unverified", func(s *wireless.Snapshot) { s.BSS.Status = evidence.StatusPartial }},
		{"dimension", "bss_unverified", func(s *wireless.Snapshot) { s.BSS.Dimension = wireless.DimensionClients }},
		{"missing radio", "bss_unverified", func(s *wireless.Snapshot) { s.BSS.Facts[0].RadioID = 0 }},
		{"duplicate", "bss_ambiguous", func(s *wireless.Snapshot) { s.BSS.Facts = append(s.BSS.Facts, s.BSS.Facts[0]) }},
		{"config", "configuration_unverified", func(s *wireless.Snapshot) { s.Configuration.Status = evidence.StatusPartial }},
		{"multiple", "configuration_unverified", func(s *wireless.Snapshot) {
			s.Configuration.Facts = append(s.Configuration.Facts, wireless.Configuration{})
		}},
		{"no binding", "template_unverified", func(s *wireless.Snapshot) { s.BSS.Facts[0].Template = "" }},
		{"missing", "template_unverified", func(s *wireless.Snapshot) { s.BSS.Facts[0].Template = "wrong" }},
		{"alias", "template_unverified", func(s *wireless.Snapshot) {
			s.Configuration.Facts[0].Templates[privateTemplate] = wireless.ServiceTemplate{Name: "other", Enabled: true}
		}},
	} {
		s := serviceController()
		tc.edit(s)
		got := wireless.CompareService(s, s.BSS.Facts[0].BSSID)
		if got.Template != "" || len(got.Checks) != 5 {
			t.Errorf("%s unverified template", tc.name)
		}
		for _, row := range got.Checks {
			if row.Verdict != "unknown" || row.Reason != tc.reason {
				t.Errorf("%s got %+v", tc.name, row)
			}
		}
	}
	for _, invalid := range []wireless.MAC{{}, {1}} {
		if got := wireless.CompareService(serviceController(), invalid); got.Checks[0].Reason != "bssid_invalid" {
			t.Errorf("invalid BSSID comparison %+v", got)
		}
	}
}

func TestCompareServiceVLAN(t *testing.T) {
	t.Parallel()
	ap := wireless.ServiceBinding{AP: "PRIVATE_ap", Radio: 1, VLAN: 30}
	inherit := wireless.ServiceBinding{AP: "PRIVATE_ap", Radio: 1}
	band := wireless.ServiceBinding{Group: "north", Band: wireless.Band5G, VLAN: 50}
	number := wireless.ServiceBinding{Group: "north", Model: "W1", Radio: 1, VLAN: 40}
	other := wireless.ServiceBinding{AP: "other", Radio: 1, VLAN: 60}
	type bindings = []wireless.ServiceBinding
	for _, tc := range []struct {
		values               bindings
		vlan, source, reason string
	}{
		{bindings{band}, "50", "group_band", ""},
		{bindings{number}, "40", "group_radio", ""},
		{bindings{ap, band}, "30", "ap_radio", ""},
		{bindings{band, ap}, "30", "ap_radio", ""},
		{bindings{inherit, number}, "20", "template", ""},
		{bindings{other, number}, "40", "group_radio", ""},
		{bindings{other}, "", "", "binding_unverified"},
		{bindings{band, number}, "", "", "binding_ambiguous"},
		{bindings{number, band}, "", "", "binding_ambiguous"},
		{bindings{ap, ap}, "", "", "binding_ambiguous"},
	} {
		s := serviceController()
		s.Configuration.Facts[0].Bindings = map[string]bindings{privateTemplate: tc.values}
		row := wireless.CompareService(s, s.BSS.Facts[0].BSSID).Checks[2]
		if row.Configured != tc.vlan || row.Source != tc.source || row.Reason != tc.reason {
			t.Errorf("%+v got %+v", tc, row)
		}
	}
}

func TestCompareServiceGroupRequiresAP(t *testing.T) {
	t.Parallel()
	s := serviceController()
	c, _ := s.Config()
	c.Bindings = map[string][]wireless.ServiceBinding{privateTemplate: {{Group: "north", Band: wireless.Band5G, VLAN: 10}}}
	check := func(reason string) {
		t.Helper()
		got := wireless.CompareService(s, s.BSS.Facts[0].BSSID)
		if row := got.Checks[2]; row.Verdict != "unknown" || row.Reason != reason || got.Checks[0].Verdict != "match" {
			t.Errorf("want %s got %+v", reason, got)
		}
	}
	s.AccessPoints.Facts[0].Radios[0].Type = ""
	check("band_unverified")
	c.Groups = map[string]wireless.APGroup{"south": {APs: []string{"PRIVATE_ap"}}}
	check("ap_group_mismatch")
	s.AccessPoints.Facts[0].Radios = nil
	check("radio_unverified")
	s.AccessPoints.Status = evidence.StatusPartial
	check("ap_unverified")
}

func TestInspectService(t *testing.T) {
	t.Parallel()
	c, _ := serviceController().Config()
	got := wireless.InspectService(c, privateTemplate)
	assertServicePublic(t, got)
	if got.Enabled == nil || !*got.Enabled || got.VLAN == nil || *got.VLAN != 20 || got.Access != "802.1X" ||
		got.AuthStatus != "configured" || got.AuthServers == nil || *got.AuthServers != 1 {
		t.Fatalf("service facts %+v", got)
	}
	for _, tc := range []struct{ akm, auth, status, reason string }{
		{"", "", "unknown", "access_unverified"},
		{"sae", "", "unknown", "access_unverified"},
		{"psk", "dot1x", "unknown", "access_unverified"},
		{"psk", "", "not_applicable", ""},
		{"dot1x", "", "unknown", "auth_domain_unverified"},
		{"", "mac", "unknown", "auth_domain_unverified"},
	} {
		c.Templates["unused"] = wireless.ServiceTemplate{Name: "unused", AKM: tc.akm, ClientSecurity: tc.auth}
		got := wireless.InspectService(c, "unused")
		if got.Enabled != nil || got.VLAN != nil || got.AuthStatus != tc.status || got.Reason != tc.reason || got.AuthServers != nil {
			t.Errorf("%+v got %+v", tc, got)
		}
	}
}

func TestInspectServicePortalRequiresBothAuthenticators(t *testing.T) {
	t.Parallel()
	c, _ := serviceController().Config()
	c.Templates["guest"] = wireless.ServiceTemplate{
		Name: "guest", ClientSecurity: "mac", Portal: true, PortalWebServer: "PRIVATE_web",
		MACDomain: "PRIVATE_users", PortalDomain: "PRIVATE_portal", IgnoreAuthentication: true,
	}
	check := func(reason string) {
		t.Helper()
		got := wireless.InspectService(c, "guest")
		if got.AuthStatus != "unknown" || got.Reason != reason || got.AuthServers != nil {
			t.Errorf("want %s got %+v", reason, got)
		}
	}
	check("portal_endpoint_unverified")
	c.PortalServers = map[string]string{"PRIVATE_web": "https://example.org/PRIVATE_login"}
	check("auth_domain_unverified")
	c.Domains["PRIVATE_portal"] = wireless.Domain{Name: "PRIVATE_portal", Authentication: map[string]string{"portal": "PRIVATE_alt"}}
	check("auth_scheme_unverified")
	c.Radius["PRIVATE_alt"] = wireless.RadiusScheme{Name: "PRIVATE_alt", Authentication: []string{"0.0.0.0"}}
	check("auth_server_unverified")
	c.Radius["PRIVATE_alt"] = wireless.RadiusScheme{Name: "PRIVATE_alt", Authentication: []string{"::ffff:192.0.2.5", "2001:db8::1"}}
	got := wireless.InspectService(c, "guest")
	assertServicePublic(t, got)
	if got.AuthStatus != "configured" || got.AuthServers == nil || *got.AuthServers != 2 {
		t.Errorf("unique server count %+v", got)
	}
	delete(c.Domains, "PRIVATE_users")
	check("auth_domain_unverified")
}

func BenchmarkCompareService(b *testing.B) {
	s := serviceController()
	target := s.BSS.Facts[0]
	s.BSS.Facts = make([]wireless.BSS, 10000)
	for i := range s.BSS.Facts {
		s.BSS.Facts[i] = target
		s.BSS.Facts[i].BSSID = wireless.MAC{2, 1, 0, 0, byte(i >> 8), byte(i)}
	}
	bssid := s.BSS.Facts[9999].BSSID
	b.ReportAllocs()
	for b.Loop() {
		wireless.CompareService(s, bssid)
	}
}

func TestTemplateAccessNeedsEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		akm, user string
		portal    bool
		want      wireless.AccessMethod
	}{
		{"", "", false, wireless.AccessUnknown},
		{"", "bypass", false, wireless.AccessUnknown},
		{"psk", "802.1x", false, wireless.AccessUnknown},
		{"802.1x", "mac", false, wireless.AccessUnknown},
		{"802.1x", "bypass", false, wireless.AccessUnknown},
		{"", "802.1x", true, wireless.AccessUnknown},
		{"sae", "mac", false, wireless.AccessUnknown},
		{"psk", "mac", true, wireless.AccessPSKMACPortal},
		{"psk", "", true, wireless.AccessUnknown},
		{wireless.AKMNone, "bypass", false, wireless.AccessOpen},
		{"", "mac", true, wireless.AccessMACPortal},
		{"802.1x", "dot1x", false, wireless.AccessDot1X},
	} {
		tpl := wireless.ServiceTemplate{AKM: tc.akm, ClientSecurity: tc.user, Portal: tc.portal}
		if got := tpl.Access(); got != tc.want {
			t.Errorf("got %s for %+v", got, tc)
		}
	}
}

func TestTemplateRejectsUnverifiedNames(t *testing.T) {
	t.Parallel()
	c, _ := serviceController().Config()
	for _, tpl := range []wireless.ServiceTemplate{
		{Name: "other", Enabled: true, SSID: "Office"},
		{Name: "invalid", Enabled: true, Disabled: true, SSID: "Office"},
	} {
		c.Templates["invalid"] = tpl
		if _, ok := c.TemplateForSSID("Office"); ok {
			t.Error("invalid template selected")
		}
		if got := wireless.InspectService(c, "invalid"); got.Reason != "template_unverified" {
			t.Errorf("unverified template %+v", got)
		}
	}
}
