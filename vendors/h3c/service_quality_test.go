package h3c_test

import (
	"strings"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func serviceSnapshot(body string) *wireless.Snapshot {
	o := capture.Output{Command: h3c.CommandConfiguration, RecordedAt: recordedAt, Raw: "#\n" + body + "\n#\nreturn\n"}
	return h3c.New(h3c.Options{}).Decode(capture.Capture{Outputs: []capture.Output{o}})
}

func TestServiceAdmissionRejectsAmbiguousEvidence(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		"domain lab\n authentication lan-access radius-scheme first\n#\ndomain lab\n authentication lan-access radius-scheme second",
		"domain lab\n authentication lan-access radius-scheme first\n authentication lan-access radius-scheme second",
		"radius scheme office\n primary authentication 192.0.2.2\n#\nradius scheme office\n primary authentication 192.0.2.5",
		"portal web-server web\n url https://example.org\n#\nportal web-server web\n url https://example.net",
		"wlan service-template office\n ssid lab\n service-template enable\n undo service-template enable",
		"wlan service-template office\n ssid lab\n akm mode psk\n akm mode dot1x",
		"radius scheme rad\n primary authentication PRIVATE_VALUE key cipher PRIVATE_KEY",
	} {
		s := serviceSnapshot(body)
		cfg, ok := s.Config()
		if !ok || s.Configuration.Status.Complete() || cfg.StaticBlacklist != nil {
			t.Errorf("ambiguous %q accepted as conclusive", strings.Split(body, "\n")[0])
		}
		if strings.Contains(jsonText(t, s.Configuration), "PRIVATE_") {
			t.Error("invalid server field exposed")
		}
	}
}

func TestPortalUsesItsOwnDomain(t *testing.T) {
	t.Parallel()
	cfg := &wireless.Configuration{DefaultDomain: "portal"}
	tpl := wireless.ServiceTemplate{Name: "guest", Portal: true, ClientSecurity: "mac", MACDomain: "mac"}
	if got := cfg.Chain(tpl).Domain; got != "portal" {
		t.Fatalf("resolved portal in %q, want default domain", got)
	}
}

func TestBSSRejectsMalformedNumericFields(t *testing.T) {
	t.Parallel()
	const head = "AP name: lab\nBSSID: 0200-5e00-0030\nRadio ID: "
	for _, field := range []string{"1bad", "1\nVLAN ID: 3secret", "1\nVLAN ID: 0", "1\nVLAN ID: 4095", "1\nVLAN ID: +4"} {
		o := reply(h3c.CommandBSS, head+field+"\n", "").BSS
		if o.Status.Complete() || len(o.Facts) > 0 && (strings.HasPrefix(field, "1bad") || o.Facts[0].VLAN != 0) {
			t.Errorf("accepted invalid numeric field %q", field)
		}
	}
	for _, field := range []string{"1", "1\nVLAN ID: Not configured", "1\nVLAN ID: 4094"} {
		o := reply(h3c.CommandBSS, head+field+"\n", "").BSS
		if !o.Status.Complete() || len(o.Facts) != 1 {
			t.Errorf("rejected %q", field)
		}
	}
}

func TestServiceBindingAndState(t *testing.T) {
	t.Parallel()
	s := serviceSnapshot(`wlan    service-template  corp
 ssid Corp  Wireless
 vlan 10
 undo   service-template enable
#
wlan service-template staff
 ssid Staff
#
wlan ap lab model W1
 radio 1
  service-template corp vlan 20
#
wlan ap-group north
 radio 5g
  service-template corp vlan 30
 ap-model W2
  radio 2
   service-template staff`)
	cfg, ok := s.Config()
	if !ok || !s.Configuration.Status.Complete() {
		t.Fatalf("configuration coverage %v", s.Configuration.Issues)
	}
	off := wireless.InspectService(cfg, "corp")
	if off.Enabled == nil || *off.Enabled || cfg.Templates["corp"].SSID != "Corp  Wireless" || wireless.InspectService(cfg, "staff").Enabled != nil {
		t.Fatalf("unexpected state %+v", off)
	}
	corp, staff := cfg.Bindings["corp"], cfg.Bindings["staff"]
	if len(corp) != 2 || corp[0].AP != "lab" || corp[0].VLAN != 20 || corp[1].Band != wireless.Band5G || corp[1].Group != "north" ||
		len(staff) != 1 || staff[0].Radio != 2 || staff[0].Model != "W2" || staff[0].VLAN != 0 {
		t.Fatalf("bindings %+v", cfg.Bindings)
	}
}

func TestServiceChainFromConfiguration(t *testing.T) {
	t.Parallel()
	s := decode(t, false)
	cfg, ok := s.Config()
	if !ok {
		t.Fatal("no config")
	}
	for _, bss := range s.BSS.Facts {
		got := wireless.InspectService(cfg, bss.Template)
		if got.AuthStatus != "configured" || got.AuthServers == nil || *got.AuthServers != 2 {
			t.Errorf("auth %+v", got)
		}
		for _, row := range wireless.CompareService(s, bss.BSSID).Checks {
			if row.Verdict != "match" {
				t.Errorf("unexpected comparison %+v", row)
			}
		}
	}
	if got := wireless.InspectService(cfg, "guest"); got.AuthStatus != "unknown" || got.Reason != "auth_scheme_unverified" {
		t.Errorf("missing MAC authentication %+v", got)
	}
}

func TestServiceEndpoints(t *testing.T) {
	t.Parallel()
	s := serviceSnapshot(`radius scheme aaa
 primary authentication ipv6 2001:db8::1 key cipher PRIVATE_KEY
 secondary authentication 192.0.2.3 key simple PRIVATE_VALUE
 primary accounting 192.0.2.4
 nas-ip 192.0.2.5
#
portal web-server login
 url https://user:PRIVATE_AUTH@example.org/login?token=PRIVATE_TOKEN#PRIVATE_FRAGMENT`)
	cfg, ok := s.Config()
	if !ok || !s.Configuration.Status.Complete() || strings.Contains(jsonText(t, s.Configuration), "PRIVATE_") {
		t.Fatal("invalid or sensitive endpoint retained")
	}
	rad := cfg.Radius["aaa"]
	if strings.Join(rad.Authentication, ",") != "2001:db8::1,192.0.2.3" || rad.NASIP != "192.0.2.5" ||
		strings.Join(rad.Accounting, ",") != "192.0.2.4" || cfg.PortalServers["login"] != "https://example.org/login" {
		t.Error("wrong endpoint")
	}
}

func TestCombinedAuthenticationDefaults(t *testing.T) {
	t.Parallel()
	const body = `wlan service-template guest
 ssid lab
 akm mode psk
 client-security authentication-mode mac
 client-security ignore-authentication
 mac-authentication domain guest
 portal enable
 portal domain guest
 portal apply web-server login
 service-template enable
#
portal web-server login
 url https://example.org/login
#
radius scheme corp
 primary authentication 192.0.2.1
#
domain guest
 authentication default radius-scheme corp`
	for _, tc := range []struct {
		name, extra, reason string
		invalid             bool
	}{
		{name: "default"},
		{name: "explicit portal", extra: "\n authentication portal radius-scheme corp"},
		{name: "explicit local MAC", extra: "\n authentication lan-access local", reason: "auth_scheme_unverified"},
		{name: "missing MAC target", extra: "\n authentication lan-access radius-scheme other", reason: "auth_scheme_unverified"},
		{name: "duplicate default", extra: "\n authentication default local", invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := serviceSnapshot(body + tc.extra)
			if s.Configuration.Status.Complete() == tc.invalid {
				t.Fatal("unexpected coverage")
			}
			if tc.invalid {
				return
			}
			cfg, _ := s.Config()
			got := wireless.InspectService(cfg, "guest")
			if got.Access != "PSK+MAC+Portal" || got.Reason != tc.reason ||
				tc.reason == "" && (got.AuthStatus != "configured" || got.AuthServers == nil || *got.AuthServers != 1) {
				t.Errorf("unexpected combined authentication %+v", got)
			}
		})
	}
}
