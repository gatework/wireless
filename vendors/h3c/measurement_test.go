package h3c_test

import (
	"strings"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestConflictingAPMeasurements(t *testing.T) {
	t.Parallel()
	for _, reverse := range []bool{false, true} {
		pair := func(a, b string) string {
			if reverse {
				a, b = b, a
			}
			return a + "\n" + b + "\n"
		}
		raw := "AP name: APX\n" + pair("State: Idle", "State: Run") +
			"Echo requests: 1000\n" + pair("Lost echo responses: 900", "Lost echo responses: 0") +
			"Radio 1:\n    State: Up\n" + pair("    Channel usage(%): 90", "    Channel usage(%): 0") +
			"    Channel usage(%): 0\nRadio 2:\n" + pair("    State: Up", "    Admin state: Down")
		s := reply(h3c.CommandAccessPoints, raw, "")
		a := s.AccessPoints
		if a.Status != evidence.StatusPartial || len(a.Facts) != 1 || len(a.Issues) < 4 || a.Issues[0].Source == nil || a.Issues[0].Source.Line != 3 {
			t.Fatalf("reverse=%t status=%s rows=%d issues=%+v", reverse, a.Status, len(a.Facts), a.Issues)
		}
		ap := a.Facts[0]
		if ap.State.Known() || !ap.EchoLossUnknown || len(ap.Radios) != 2 || !ap.Radios[0].UsageUnknown || ap.Radios[0].Measured() || !ap.Radios[1].StateUnknown {
			t.Fatalf("reverse=%t conflicting values still used: %+v", reverse, ap)
		}
	}
}

func TestZeroMeasurementsAndMissingValues(t *testing.T) {
	t.Parallel()
	raw := "Total AP licenses: 10\nRemaining local AP licenses: 0\nAP name: APX\nState: Run\nEcho requests: 1000\nLost echo responses: 0\n" +
		"Radio 1:\n    State: Up\n    Admin state: Up\n    Channel usage(%): 0%\n" +
		"Radio 2:\n    State: Up\nRadio 3:\n    State: Up\n    Channel usage(%): -0\nRadio 4:\n    State: Up\n    Channel usage(%): 101"
	s := reply(h3c.CommandAccessPoints, raw, "")
	if !s.AccessPoints.Status.Complete() || len(s.AccessPoints.Facts) != 1 || s.Capacity.LicensesRemainingUnknown || s.Capacity.LicensesRemaining != 0 {
		t.Fatal("valid AP and license balance lost")
	}
	ap := s.AccessPoints.Facts[0]
	if ap.EchoLossUnknown || ap.LostEchoes != 0 || len(ap.Radios) != 4 || !ap.Radios[0].Measured() || ap.Radios[0].Usage != 0 {
		t.Fatal("valid zero or matching state aliases lost")
	}
	for _, r := range ap.Radios[1:] {
		if r.Measured() || !r.UsageUnknown {
			t.Errorf("radio %d accepted an invalid measurement", r.ID)
		}
	}
}

func TestConflictingStationFields(t *testing.T) {
	t.Parallel()
	const station = "MAC address: 0200-5e10-0001\n"
	c := reply(h3c.CommandClients, station+"AP name: APX\nAP name: APY\nRSSI: 10\nRSSI: 40", "").Clients
	if c.Status != evidence.StatusPartial || len(c.Facts) != 1 || c.Facts[0].APName != "" || c.Facts[0].RSSI != 0 {
		t.Fatal("conflicting station fields produced a usable association")
	}
	a := reply(h3c.CommandDot1X, "User "+station+"Authorization VLAN: 10\nAuthorization VLAN: 20", "").Dot1X
	if a.Status != evidence.StatusPartial || len(a.Facts) != 1 || a.Facts[0].AuthorizedVLAN != 0 {
		t.Fatal("conflicting VLAN produced a usable authorization")
	}
}

func TestInvalidRadioPolicyLowersCoverage(t *testing.T) {
	t.Parallel()
	const prefix = "#\nwlan ap AP1 model M\n radio 1\n  "
	for _, line := range []string{
		"option client reject enable rssi 9999999999999999999999999",
		"option client reject enable rssi 21oops",
		"option roam-navigation enable rssi 99?",
		"option roam-navigation enable rssi 20 extension",
		"option roam-navigation enable rssi 20 extension 9999999999999999999999999",
		"sacp anti-sticky enabled-malformed",
		"sacp anti-sticky enable rssi 9999999999999999999999999 interval 10",
		"sacp anti-sticky enable interval 9999999999999999999999999",
		"sacp anti-sticky enable rssi 20 interval",
		"channel band-width 40oops",
		"channel 9999999999999999999999999",
		"max-power 9999999999999999999999999",
	} {
		s := reply(h3c.CommandConfiguration, prefix+line+"\n#\nreturn", "")
		cfg, ok := s.Config()
		if !ok || s.Configuration.Status != evidence.StatusPartial || cfg.StaticBlacklist != nil || cfg.APs["AP1"].Radios[1] != (wireless.RadioPolicy{Invalid: true}) {
			t.Errorf("accepted malformed policy %q", line)
		}
		if len(s.Configuration.Issues) == 0 || s.Configuration.Issues[0].Source == nil || s.Configuration.Issues[0].Source.Line != 4 || strings.Contains(jsonText(t, s.Configuration.Issues), line) {
			t.Errorf("invalid source attribution for %q", line)
		}
	}
}

func TestRadioPolicyTokenBoundaries(t *testing.T) {
	t.Parallel()
	const raw = "#\nwlan ap AP1 model M\n radio 1\n  option client reject enable rssi 20\n  sacp anti-sticky enable rssi 25 interval 5\n  option roam-navigation enable rssi 30 vendor-extension 5\n  max-power 15\n  channel band-width 40\n  channel 36\n  another-vendor-extension value\n  channel auto-select whitelist 36 40\n#\nreturn"
	s := reply(h3c.CommandConfiguration, raw, "")
	cfg, ok := s.Config()
	want := wireless.RadioPolicy{RejectRSSI: 20, AntiSticky: true, AntiStickyRSSI: 25, AntiStickyInterval: 5, RoamNavigationRSSI: 30, MaxPower: 15, Bandwidth: 40, Channel: 36}
	if !ok || !s.Configuration.Status.Complete() || cfg.APs["AP1"].Radios[1] != want {
		t.Fatal("valid policy or unrelated vendor directive rejected")
	}
}
