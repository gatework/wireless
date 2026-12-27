package h3c_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestReadbackRejectsAmbiguousReplies(t *testing.T) {
	t.Parallel()
	v := h3c.New(h3c.Options{})
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	for _, kind := range []action.Kind{action.KindKick, action.KindBlock, action.KindUnblock} {
		script, err := v.Render(kind, mac)
		if err != nil {
			t.Fatal(err)
		}
		for _, tail := range []string{
			"<AC>\n<AC>", "<AC>\n[AC]", "[Permission denied]", "Error : denied\n<AC>",
			"<AC>\nTotal entries: 0\n<AC>", "---- More ----\n<AC>", "\xff\n<AC>",
		} {
			if _, err := v.Observe(kind, mac, script.Readback+"\n"+tail); err == nil {
				t.Errorf("%s accepted invalid reply %q", kind, tail)
			}
		}
	}
	const client = "MAC address: 0200-5e10-0001\n"
	for _, raw := range []string{
		client + "Online time: 1second",
		client + "Online time: 1hour\nOnline time: 1second\n<AC>",
		client + "Online time: 2hours\ndisplay current-configuration\n<AC>",
	} {
		if _, err := v.Observe(action.KindKick, mac, raw); err == nil {
			t.Errorf("accepted ambiguous online time %q", raw)
		}
	}
	for _, d := range []string{"1s 1s", "2minutes 1hour"} {
		st, err := v.Observe(action.KindKick, mac, client+"Online time: "+d+"\n<AC>")
		if err != nil || !st.Present || st.OnlineKnown {
			t.Errorf("invalid duration %q produced %+v, %v", d, st, err)
		}
	}
	for _, raw := range []string{"MAC address\nMAC address\n<AC>", mac.H3C() + "\nMAC address\n<AC>"} {
		if _, err := v.Observe(action.KindBlock, mac, raw); err == nil {
			t.Errorf("accepted duplicate or misplaced header %q", raw)
		}
	}
}

func TestActionRequiresStationMAC(t *testing.T) {
	t.Parallel()
	v := h3c.New(h3c.Options{})
	for _, text := range []string{"0000-0000-0000", "0100-5e10-0001", "ffff-ffff-ffff"} {
		m, _ := wireless.ParseMAC(text)
		for _, k := range []action.Kind{action.KindKick, action.KindBlock, action.KindUnblock} {
			if _, err := v.Render(k, m); !errors.Is(err, action.ErrInvalid) {
				t.Errorf("rendered %s on %s", k, text)
			}
			if _, err := v.Observe(k, m, "Total entries: 0"); !errors.Is(err, action.ErrInvalid) {
				t.Errorf("observed %s on %s", k, text)
			}
		}
	}
}

func TestMalformedConfigurationCannotProveAbsence(t *testing.T) {
	t.Parallel()
	const section = "#\n sysname AC\n#\n"
	const directive = "wlan static-blacklist mac-address 0200-5e10-0001"
	for _, raw := range []string{
		h3c.CommandConfiguration + "\n" + section + "return",
		section + "return\n<AC>\n<AC>",
		section + "return\n" + directive,
		section + "wlan service-template corp\n " + directive + "\n#\nreturn",
		section + "---- More ----\n sysname ignored\n#\nreturn",
		section + "return\nError : permission denied",
	} {
		s := reply(h3c.CommandConfiguration, raw, "")
		cfg, ok := s.Config()
		if s.Configuration.Status.Complete() || ok && (cfg.StaticBlacklist != nil || cfg.Sysname == "ignored") {
			t.Fatalf("accepted invalid configuration %q", raw)
		}
	}
}

func TestCredentialsOmittedFromDecodedFacts(t *testing.T) {
	t.Parallel()
	const secret = "synthetic-credential"
	const fields = "Password: " + secret + "\n    " + secret + "\nPre-shared key: " + secret + "\n"
	const station = "MAC address: 0200-5e10-0001\n"
	c := capture.Capture{Outputs: []capture.Output{
		{Command: h3c.CommandClients, Raw: station + "Username: alice\n" + fields + "RSSI: 30"},
		{Command: h3c.CommandDot1X, Raw: "User " + station + "RADIUS shared key: " + secret},
		{Command: h3c.CommandAccessPoints, Raw: "AP name: lab\n" + fields + "Radio 1:\n    Password:\n        Value: " + secret},
		{Command: h3c.CommandBlocked, Raw: "0200-5e10-0001 password " + secret},
		{Command: h3c.CommandConfiguration, Raw: "#\nportal web-server web\n url https://example:" + secret +
			"@portal.example.com/login?token=" + secret + "#" + secret + "\n#\nreturn"},
	}}
	v := h3c.New(h3c.Options{})
	s := v.Decode(c)
	if strings.Contains(jsonText(t, s), secret) {
		t.Fatal("credential copied into a snapshot")
	}
	if len(s.Clients.Facts) != 1 || s.Clients.Facts[0].Username != "alice" || s.Clients.Facts[0].RSSI != 30 {
		t.Fatal("credential suppression damaged neighboring fields")
	}
	if cfg, ok := s.Config(); !ok || cfg.PortalServers["web"] != "https://portal.example.com/login" {
		t.Fatal("missing sanitized portal endpoint")
	}
	entries, err := v.StaticBlacklist(t.Context(), capture.Output{Raw: "Total entries: 1\n0200-5e10-0001 key=" + secret})
	if err != nil || len(entries) != 1 || strings.Contains(jsonText(t, entries), secret) {
		t.Fatal("unsafe blacklist detail")
	}
}

func TestUnframedEmptyAndMisdirectedStationReplies(t *testing.T) {
	t.Parallel()
	v := h3c.New(h3c.Options{})
	for _, raw := range []string{"", "   \n", "<AC>"} {
		for _, cmd := range v.CollectCommands() {
			s := reply(cmd, raw, "")
			for _, dim := range wireless.Dimensions() {
				if status, _, _ := s.Observed(dim); status.Usable() {
					t.Fatalf("%q: %s accepts unframed empty body", cmd, dim)
				}
			}
		}
	}
	m, _ := wireless.ParseMAC("0200-5e10-0001")
	v = v.ForStation(m)
	dims := []evidence.Dimension{wireless.DimensionClients, wireless.DimensionDot1X, wireless.DimensionMAC}
	c := capture.Capture{}
	for i, cmd := range v.CollectCommands(dims...) {
		raw := "MAC address: 0200-5e10-0002"
		if i > 0 {
			raw = "User " + raw
		}
		c.Outputs = append(c.Outputs, capture.Output{Command: cmd, Raw: raw})
	}
	s := v.Decode(c)
	for _, dim := range dims {
		if status, n, _ := s.Observed(dim); status != evidence.StatusPartial || n != 0 {
			t.Fatalf("misdirected %s: %s, %d facts", dim, status, n)
		}
	}
}

func TestReadbacksHonorCancellation(t *testing.T) {
	t.Parallel()
	v := h3c.New(h3c.Options{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, raw := range []string{"", "Total entries: 0", "Total entries: 1\n0200-5e10-0001"} {
		o := capture.Output{Raw: raw}
		if out, err := v.StaticBlacklist(ctx, o); out != nil || !errors.Is(err, context.Canceled) {
			t.Fatal("blacklist ignored cancellation")
		}
		if out, err := v.RoamTrack(ctx, o); out != nil || !errors.Is(err, context.Canceled) {
			t.Fatal("roaming history ignored cancellation")
		}
	}
}

func TestRoamTrackRejectsMalformedRows(t *testing.T) {
	t.Parallel()
	v := h3c.New(h3c.Options{})
	for _, tail := range []string{
		"unrecognized",
		"2026-02-30 01:02:03 00hr 02min 30sec 192.0.2.1",
		"0000:08:60:42 192.0.2.1",
		"9223372036854775807:00:00:00 192.0.2.1",
		"9223372036854775807hr 00min 00sec 192.0.2.1",
	} {
		o := capture.Output{Raw: "Total entries: 1\n0200-5e20-0011 " + tail}
		if rows, err := v.RoamTrack(t.Context(), o); len(rows) != 0 || !errors.Is(err, h3c.ErrRoamTrack) {
			t.Errorf("accepted malformed roaming history %q", tail)
		}
	}
}

func TestCapturePromptCannotHideARejection(t *testing.T) {
	t.Parallel()
	const denied = "% Permission denied"
	v := h3c.New(h3c.Options{})
	o := capture.Output{Command: h3c.CommandStaticBlacklist, Raw: "Total entries: 0\n" + denied, Prompt: denied}
	if _, err := v.StaticBlacklist(t.Context(), o); err == nil {
		t.Error("rejection removed as prompt")
	}
	o.Command = h3c.CommandBlocked
	if s := v.Decode(capture.Capture{Outputs: []capture.Output{o}}); s.Blocked.Status != evidence.StatusFailed {
		t.Error("rejection became an empty block list")
	}
}
