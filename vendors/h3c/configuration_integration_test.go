//go:build integration

package h3c_test

import "testing"

// TestAuthorizationException requires the paired netparse grammar.
func TestAuthorizationException(t *testing.T) {
	t.Parallel()
	s := serviceSnapshot("wlan service-template lab\n client-security ignore-authorization")
	cfg, ok := s.Config()
	if !ok || !s.Configuration.Status.Complete() {
		t.Fatal("unrecognized authorization exception")
	}
	tpl := cfg.Templates["lab"]
	if !tpl.IgnoreAuthorization || tpl.IgnoreAuthentication {
		t.Fatal("authorization changed authentication")
	}
}
