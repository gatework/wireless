package wireless_test

import (
	"strconv"
	"testing"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
)

func TestServiceRejectsAmbiguousModel(t *testing.T) {
	t.Parallel()
	s := serviceController()
	b := s.BSS.Facts[0]
	c, _ := s.Config()
	c.Bindings = map[string][]wireless.ServiceBinding{privateTemplate: {{AP: b.APName, Model: "W2", Radio: b.RadioID, VLAN: 30}}}
	if got := wireless.CompareService(s, b.BSSID).Checks[2]; got.Reason != "ap_model_mismatch" || got.Verdict != "unknown" {
		t.Errorf("model mismatch %+v", got)
	}
	s.AccessPoints.Status = evidence.StatusNotRequested
	if got := wireless.CompareService(s, b.BSSID).Checks[2]; got.Source != "ap_radio" || got.Verdict != "mismatch" {
		t.Errorf("explicit AP binding %+v", got)
	}
}

func TestServiceRejectsInvalidAuthEndpoints(t *testing.T) {
	t.Parallel()
	c, _ := serviceController().Config()
	for _, value := range []string{"255.255.255.255", "::ffff:0.0.0.0", "::ffff:224.0.0.1", "ff02::1", "2001:db8::1%eth0", "PRIVATE_host"} {
		c.Radius["PRIVATE_rad"] = wireless.RadiusScheme{Name: "PRIVATE_rad", Authentication: []string{value}}
		if got := wireless.InspectService(c, privateTemplate); got.Reason != "auth_server_unverified" {
			t.Errorf("accepted invalid auth server %s", value)
		}
	}
	c.Templates["guest"] = wireless.ServiceTemplate{Name: "guest", Portal: true, PortalWebServer: "web"}
	for _, value := range []string{"", "PRIVATE_host", "file:///login", "https:///login"} {
		c.PortalServers = map[string]string{"web": value}
		if got := wireless.InspectService(c, "guest"); got.Reason != "portal_endpoint_unverified" {
			t.Errorf("accepted invalid portal %s", value)
		}
	}
}

func TestServiceKnownUserAuthDoesNotProveChain(t *testing.T) {
	t.Parallel()
	s := serviceController()
	b := &s.BSS.Facts[0]
	b.UserAuth = "oui"
	row := wireless.CompareService(s, b.BSSID).Checks[4]
	if row.Observed != "oui" || row.Verdict != "mismatch" {
		t.Errorf("unrecognized user authentication mode %+v", row)
	}
	c, _ := s.Config()
	c.Templates["unsupported"] = wireless.ServiceTemplate{Name: "unsupported", AKM: "psk", ClientSecurity: "oui"}
	if got := wireless.InspectService(c, "unsupported"); got.AuthStatus != "unknown" || got.Access != "" {
		t.Errorf("unsupported method reported as known %+v", got)
	}
}

func BenchmarkCompareServiceGroup(b *testing.B) {
	s := serviceController()
	c, _ := s.Config()
	aps := make([]string, 10000)
	for i := range aps {
		aps[i] = "ap-" + strconv.Itoa(i)
	}
	aps[len(aps)-1] = s.BSS.Facts[0].APName
	c.Groups = map[string]wireless.APGroup{"north": {APs: aps}}
	c.Bindings = map[string][]wireless.ServiceBinding{privateTemplate: {{Group: "north", Band: wireless.Band5G, VLAN: 20}}}
	bssid := s.BSS.Facts[0].BSSID
	b.ReportAllocs()
	for b.Loop() {
		wireless.CompareService(s, bssid)
	}
}
