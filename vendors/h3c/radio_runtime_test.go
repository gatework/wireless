package h3c_test

import (
	"strings"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestRadioRuntimeReadings(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		channel string
		mode    string
		power   string
		noise   string
		width   string
	}{
		{"44", "", "17", "-89", "20MHz"},
		{"44(auto)", "auto", "17 dBm", "-89 dBm", "20/40/80MHz"},
		{"44<auto>", "auto", "17dBm", "-89dBm", "20/40/80/160/(80+80)MHz"},
		{"44 (avoid radar)", "avoid radar", "17 DBM", "-89 DBM", "40 MHz"},
		{"44<avoid radar>", "avoid radar", "17", "-89", "320MHz"},
	} {
		raw := "AP name: LAB\nRadio 1:\n    State: Up\n    Channel: " + tc.channel + "\n    Max power: " + tc.power + "\n    Noise floor: " + tc.noise + "\n    Channel bandwidth: " + tc.width
		s := reply(h3c.CommandAccessPoints, raw, "")
		r, ok := s.AccessPoints.Facts[0].Radio(1)
		if !ok || !s.AccessPoints.Status.Complete() || r.Channel != 44 || r.ChannelMode != tc.mode || r.MaxPower != 17 || r.NoiseFloor != -89 || r.Bandwidth != tc.width {
			t.Errorf("valid radio values lost: %+v, got %+v", tc, r)
		}
	}
}

func TestRadioRuntimeIgnoresInvalidNumbers(t *testing.T) {
	t.Parallel()
	for _, fields := range [][4]string{
		{"44oops", "17oops", "-89oops", "40oops"},
		{"-44", "-17", "89", "40MHz broken"},
		{"44(auto) junk", "17 dB", "-89 dBm?", "40.5MHz"},
		{"44(auto", "17.5", "-89.4", "40.2"},
		{"44(private-text)", "17 18", "-89dBm more", "42MHz"},
		{"44<auto)", "17 dBm dBm", "-89dB", "+40MHz"},
		{"999", "999", "-999", "999MHz"},
		{"99999999999999999999(auto)", "99999999999999999999", "-99999999999999999999dBm", "99999999999999999999MHz"},
	} {
		raw := "AP name: LAB\nRadio 1:\n    State: Up\n    Channel usage(%): 0\n    Channel: " + fields[0] + "\n    Max power: " + fields[1] + "\n    Noise floor: " + fields[2] + "\n    Channel bandwidth: " + fields[3]
		s := reply(h3c.CommandAccessPoints, raw, "")
		r, ok := s.AccessPoints.Facts[0].Radio(1)
		if !ok || !r.Measured() || r.Channel != 0 || r.ChannelMode != "" || r.MaxPower != 0 || r.NoiseFloor != 0 || r.Bandwidth != "" {
			t.Errorf("bad readings became measurements: %v: %+v", fields, r)
		}
	}
}

func TestRadioRuntimeState(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		fields      string
		admin       string
		operational string
		partial     bool
	}{
		{"Admin state: Up", "up", "", false},
		{"State: Up\n    Admin state: Up", "up", "up", false},
		{"Admin state: Up\n    State: Down", "up", "down", false},
		{"State: Up\n    Admin state: Down", "down", "", true},
		{"Admin state: Down\n    State: Up", "down", "", true},
		{"State: Up\n    State: Down\n    State: Up\n    Admin state: Up", "up", "", true},
		{"State: Up\n    Admin state: Down\n    Admin state: Up", "", "", true},
		{"Admin state: Up\n    State: N/A", "up", "", false},
		{"State: Bad", "", "", false},
	} {
		raw := "AP name: LAB\nRadio 1:\n    " + tc.fields + "\n    Channel usage(%): 0"
		s := reply(h3c.CommandAccessPoints, raw, "")
		r, ok := s.AccessPoints.Facts[0].Radio(1)
		if !ok || (s.AccessPoints.Status == evidence.StatusPartial) != tc.partial || (r.AdminUp != nil) != (tc.admin != "") ||
			r.AdminUp != nil && *r.AdminUp != (tc.admin == "up") || r.OperationalKnown() != (tc.operational != "") ||
			r.Measured() != (tc.operational == "up") || r.OperationalKnown() && r.Up != (tc.operational == "up") {
			t.Errorf("state %q: got %+v, status %v", tc.fields, r, s.AccessPoints.Status)
		}
	}
}

func TestRadioRuntimeBadHeaderIsolation(t *testing.T) {
	t.Parallel()
	for _, header := range []string{"Radio 0:", "Radio -1:", "Radio 2147483648:", "Radio 99999999999999999999:", "Radio 1oops:", "Radio invalid:", "Radio 3", "Radio 2: unexpected"} {
		raw := "AP name: LAB\nState: Run\nRadio 1:\n    State: Up\n" + header + "\n    State: Down\n    Channel: 44\nRadio 2:\n    State: Up"
		s := reply(h3c.CommandAccessPoints, raw, "")
		ap := s.AccessPoints.Facts[0]
		if s.AccessPoints.Status != evidence.StatusPartial || ap.State != wireless.APRun || len(ap.Radios) != 2 || ap.Radios[0].ID != 1 || !ap.Radios[0].Up || ap.Radios[0].Channel != 0 || ap.Radios[1].ID != 2 {
			t.Errorf("bad radio scope %q crossed into AP or sibling: %+v", header, ap)
		}
		issues := s.AccessPoints.Issues
		if len(issues) == 0 || issues[0].Source == nil || issues[0].Source.Line != 5 || strings.Contains(jsonText(t, issues), header) {
			t.Errorf("missing safe line issue for %q", header)
		}
	}
	s := reply(h3c.CommandAccessPoints, "AP name: LAB\nRadio 1:\n    State: Down\nRadio 01:\n    State: Up", "")
	if _, ok := s.AccessPoints.Facts[0].Radio(1); ok || s.AccessPoints.Status != evidence.StatusPartial {
		t.Fatal("duplicate radio accepted as a unique join key")
	}
}
