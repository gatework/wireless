package h3c_test

import (
	"testing"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestRadioBandInheritance(t *testing.T) {
	t.Parallel()
	const raw = `#
wlan ap-group floor
 ap LAB-1
 radio 2.4g
  radio disable
  channel band-width 20
 radio 5g
  radio enable
  channel band-width 40
  max-power 18
 ap-model MODEL
  radio 1
   max-power 10
#
wlan ap LAB-1 model MODEL
 radio 1
  radio disable
  channel 36
#
return`
	s := reply(h3c.CommandConfiguration, raw, "")
	c, ok := s.Config()
	if !ok {
		t.Fatal("missing configuration")
	}
	if !s.Configuration.Status.Complete() {
		t.Fatal("valid band and model views rejected")
	}
	p := c.PolicyForBand("", "MODEL", "LAB-1", 1, wireless.Band5G)
	if p.Enabled == nil || *p.Enabled || p.Bandwidth != 40 || p.MaxPower != 10 || p.Channel != 36 {
		t.Fatalf("group/model/AP inheritance: %+v", p)
	}
	p = c.PolicyForBand("floor", "MODEL", "LAB-2", 1, wireless.Band5G)
	if p.Enabled == nil || !*p.Enabled || p.Bandwidth != 40 || p.MaxPower != 10 || p.Channel != 0 {
		t.Fatalf("AP override leaked into group: %+v", p)
	}
	p = c.PolicyForBand("floor", "MODEL", "LAB-2", 2, wireless.Band2G4)
	if p.Enabled == nil || *p.Enabled || p.Bandwidth != 20 || p.MaxPower != 0 {
		t.Fatalf("band view crossed scope: %+v", p)
	}
	if p := c.PolicyFor("floor", "MODEL", "LAB-2", 1); p.Enabled != nil || p.Bandwidth != 0 || p.MaxPower != 10 {
		t.Fatalf("a numbered radio has no implicit band: %+v", p)
	}
}

func TestAPIncompleteMeasurements(t *testing.T) {
	t.Parallel()
	if got := reply(h3c.CommandAccessPoints, "Unsupported heading: 0", "").AccessPoints; got.Status.Complete() {
		t.Fatal("unknown heading proved absence")
	}
	if got := reply(h3c.CommandAccessPoints, "Total number of APs: 0", "").AccessPoints; !got.Status.Complete() || len(got.Facts) != 0 {
		t.Fatal("explicit zero count rejected")
	}
	for _, value := range []string{"", "N/A", "-1", "0?", "11", "9999999999999999999999999", "0"} {
		raw := "Total AP licenses: 10\nRemaining local AP licenses: " + value +
			"\nAP name: AP-1\nState: Run\nEcho requests: 10\nLost echo responses: " + value +
			"\nRadio 1:\n    State: N/A\n    Channel usage(%): 0\nRadio 2:\n    State: Down"
		s := reply(h3c.CommandAccessPoints, raw, "")
		if !s.AccessPoints.Status.Complete() || len(s.AccessPoints.Facts) != 1 {
			t.Fatal("missing optional readings invalidated AP identity")
		}
		ap := s.AccessPoints.Facts[0]
		unknown := value != "0"
		if ap.EchoLossUnknown != unknown || s.Capacity.LicensesRemainingUnknown != unknown || ap.EchoLoss() != 0 {
			t.Errorf("counters misclassified for %q", value)
		}
		if !ap.Radios[0].StateUnknown || ap.Radios[0].Measured() || ap.Radios[1].StateUnknown || ap.Radios[1].Up {
			t.Fatal("unknown state confused with Down")
		}
	}
}
