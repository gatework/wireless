package diagnose_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
)

func TestAdmissionNeedsCompatibleTemplateEvidence(t *testing.T) {
	t.Parallel()
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*wireless.Snapshot)
		want   bool
	}{
		{"same batch", func(*wireless.Snapshot) {}, true},
		{"boundary", func(s *wireless.Snapshot) { s.Configuration.ObservedAt = s.Clients.ObservedAt.Add(30 * time.Minute) }, true},
		{"old configuration", func(s *wireless.Snapshot) { s.Configuration.ObservedAt = s.Clients.ObservedAt.Add(-time.Hour) }, false},
		{"old BSS", func(s *wireless.Snapshot) { s.BSS.ObservedAt = s.Clients.ObservedAt.Add(-time.Hour) }, false},
		{"nontransitive window", func(s *wireless.Snapshot) {
			s.BSS.ObservedAt = s.Clients.ObservedAt.Add(-20 * time.Minute)
			s.Configuration.ObservedAt = s.Clients.ObservedAt.Add(20 * time.Minute)
		}, false},
		{"partial BSS", func(s *wireless.Snapshot) { s.BSS.Status = evidence.StatusPartial }, false},
		{"missing serving BSSID", func(s *wireless.Snapshot) { s.BSS.Facts = nil }, false},
		{"mismatched template identity", func(s *wireless.Snapshot) {
			cfg, _ := s.Config()
			v := cfg.Templates["office"]
			v.Name = "foreign"
			cfg.Templates["office"] = v
		}, false},
		{"conflicting enable flags", func(s *wireless.Snapshot) {
			cfg, _ := s.Config()
			v := cfg.Templates["office"]
			v.Disabled = true
			cfg.Templates["office"] = v
		}, false},
		{"unrecognized BSS security", func(s *wireless.Snapshot) { s.BSS.Facts[0].AKM = "unverified" }, false},
		{"wrong BSS security", func(s *wireless.Snapshot) { s.BSS.Facts[0].AKM = "psk" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := wireless.Client{MAC: mac("0200-5e10-0001"), BSSID: mac("0200-5e20-0011"), SSID: "Corp", APName: "AP-1", RadioID: 1, RSSI: 31}
			ix, v := station(c, func(s *wireless.Snapshot) {
				s.BSS = complete(wireless.DimensionBSS, wireless.BSS{BSSID: c.BSSID, Template: "office", SSID: c.SSID, RadioID: c.RadioID, APName: c.APName, AKM: "802.1x"})
				s.Configuration = complete(wireless.DimensionConfiguration, wireless.Configuration{Templates: map[string]wireless.ServiceTemplate{
					"office": {Name: "office", Enabled: true, SSID: c.SSID, AKM: "dot1x", CipherSuites: []string{"tkip"}},
				}})
				tc.mutate(s)
			})
			got := codes(d.Client(ix, &v, nil))
			if (v.Template != nil) != tc.want || (v.Access == wireless.AccessDot1X) != tc.want || slices.Contains(got, diagnose.CodeNoSession) != tc.want || slices.Contains(got, diagnose.CodeLegacySecurity) != tc.want ||
				!tc.want && !slices.Contains(got, diagnose.CodeEvidencePartial) {
				t.Fatalf("template=%+v access=%v findings=%v", v.Template, v.Access, got)
			}
		})
	}
}

func TestObservedAuthenticatorOutranksConflictingConfig(t *testing.T) {
	t.Parallel()
	c := wireless.Client{MAC: mac("0200-5e10-0001"), APName: "AP-1", RadioID: 1, SSID: "Corp", UserAuth: "mac", VLAN: 50}
	ix, v := station(c, func(s *wireless.Snapshot) {
		s.Configuration = complete(wireless.DimensionConfiguration, wireless.Configuration{Templates: map[string]wireless.ServiceTemplate{
			"guest": {Name: "guest", Enabled: true, SSID: c.SSID, AKM: "dot1x", ClientSecurity: "dot1x"},
		}})
		s.MAC = complete(wireless.DimensionMAC, wireless.AuthSession{MAC: c.MAC, Kind: wireless.AuthMAC, AuthorizedVLAN: 50})
	})
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	got := codes(d.Client(ix, &v, nil))
	a, ok := v.Session()
	if !ok || a.Kind != wireless.AuthMAC || v.Access != wireless.AccessMAC || v.Template != nil || slices.Contains(got, diagnose.CodeNoSession) || !slices.Contains(got, diagnose.CodeEvidencePartial) {
		t.Fatalf("observed client was overridden: %+v, findings=%v", v, got)
	}
}

func TestSessionRowTimeIsIndependent(t *testing.T) {
	t.Parallel()
	c := wireless.Client{MAC: mac("0200-5e10-0001"), APName: "AP-1", RadioID: 1, SSID: "Corp", AKM: "802.1x", VLAN: 50}
	ix, v := station(c, func(s *wireless.Snapshot) {
		s.Dot1X = complete(wireless.DimensionDot1X, wireless.AuthSession{MAC: c.MAC, Kind: wireless.AuthDot1X, AuthorizedVLAN: 123, ObservedAt: s.Clients.ObservedAt.Add(-time.Hour)})
	})
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	got := codes(d.Client(ix, &v, nil))
	if v.SessionStatus != wireless.SessionUnverified || len(v.Sessions) != 1 || slices.Contains(got, diagnose.CodeVLANMismatch) || !slices.Contains(got, diagnose.CodeUnverifiedSession) {
		t.Fatalf("stale VLAN used: %+v, findings=%v", v, got)
	}
}

// A session must agree with the sources that establish its authenticator.
// An explicit client-side mode makes the template optional.
func TestInferredAuthenticatorRequiresOneWindow(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, akm string
		expected  wireless.SessionStatus
	}{
		{"derived from older configuration", "", wireless.SessionUnverified},
		{"directly observed", "802.1x", wireless.SessionUnique},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := wireless.Client{MAC: mac("0200-5e10-0001"), SSID: "Corp", AKM: tc.akm}
			_, v := station(c, func(s *wireless.Snapshot) {
				s.Configuration = complete(wireless.DimensionConfiguration, wireless.Configuration{Templates: map[string]wireless.ServiceTemplate{
					"office": {Name: "office", Enabled: true, SSID: c.SSID, AKM: "dot1x"},
				}})
				s.Configuration.ObservedAt = s.Clients.ObservedAt.Add(-20 * time.Minute)
				s.Dot1X = complete(wireless.DimensionDot1X, wireless.AuthSession{Kind: wireless.AuthDot1X, MAC: c.MAC, AuthorizedVLAN: 88})
				s.Dot1X.ObservedAt = s.Clients.ObservedAt.Add(20 * time.Minute)
			})
			if v.SessionStatus != tc.expected {
				t.Fatalf("status %s want %s", v.SessionStatus, tc.expected)
			}
		})
	}
}

func TestConflictingTemplateCannotEstablishAbsentSession(t *testing.T) {
	t.Parallel()
	c := wireless.Client{MAC: mac("0200-5e10-0001"), APName: "AP-1", RadioID: 1, SSID: "Corp", AKM: "802.1x"}
	ix, v := station(c, func(s *wireless.Snapshot) {
		s.Configuration = complete(wireless.DimensionConfiguration, wireless.Configuration{Templates: map[string]wireless.ServiceTemplate{
			"guest": {Name: "guest", Enabled: true, SSID: c.SSID, AKM: "psk"},
		}})
	})
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	got := codes(d.Client(ix, &v, nil))
	if v.Access != wireless.AccessDot1X || slices.Contains(got, diagnose.CodeNoSession) || !slices.Contains(got, diagnose.CodeUnverifiedSession) {
		t.Fatalf("conflicting access produced a definitive absence: %v", got)
	}
}

func TestUnknownAdmissionDoesNotExplainVLAN(t *testing.T) {
	t.Parallel()
	c := wireless.Client{MAC: mac("0200-5e10-0001"), APName: "AP-1", RadioID: 1, SSID: "Corp", VLAN: 50}
	ix, v := station(c, func(s *wireless.Snapshot) {
		s.Dot1X = complete(wireless.DimensionDot1X, wireless.AuthSession{Kind: wireless.AuthDot1X, MAC: c.MAC, InitialVLAN: 50, AuthorizedVLAN: 88})
	})
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	got := codes(d.Client(ix, &v, nil))
	if slices.Contains(got, diagnose.CodeVLANOverride) || slices.Contains(got, diagnose.CodeVLANMismatch) || len(v.Sessions) != 1 {
		t.Fatalf("unknown authenticator supplied VLAN findings: %v", got)
	}
}
