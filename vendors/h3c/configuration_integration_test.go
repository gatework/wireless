package h3c_test

import "testing"

func TestAuthorizationException(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		line                          string
		authentication, authorization bool
	}{
		{"client-security ignore-authorization", false, true},
		{"client-security ignore-authentication", true, false},
		{"client-security ignore-authentication\n client-security ignore-authorization", true, true},
	} {
		s := serviceSnapshot("wlan service-template lab\n " + tc.line)
		cfg, ok := s.Config()
		if !ok || !s.Configuration.Status.Complete() {
			t.Fatalf("unrecognized exception: %s", tc.line)
		}
		tpl := cfg.Templates["lab"]
		if tpl.IgnoreAuthorization != tc.authorization || tpl.IgnoreAuthentication != tc.authentication {
			t.Errorf("unexpected authentication or authorization flag for %s", tc.line)
		}
	}
}
