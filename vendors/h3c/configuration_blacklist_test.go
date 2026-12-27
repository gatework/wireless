package h3c_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestConfiguredStaticBlacklist(t *testing.T) {
	t.Parallel()
	const command = "wlan static-blacklist mac-address"
	const secret = "fixture-credential"
	a, _ := wireless.ParseMAC("0200-5e10-0001")
	b, _ := wireless.ParseMAC("0200-5e10-0002")
	reply := func(body string) string {
		return h3c.CommandConfiguration + "\r\n" + body + "\r\n#\r\nreturn\r\n<AC>"
	}
	for _, tc := range []struct {
		name    string
		raw     string
		failure failure.Code
		want    []wireless.MAC // nil means unknown
	}{
		{"global forms", reply(" " + command + " " + b.H3C() + "\n#\n" + command + " " + a.H3C() + " " + b.H3C()), "", []wireless.MAC{a, b}},
		{"empty body without transport framing", "#\n sysname AC\n#\nreturn", "", []wireless.MAC{}},
		{"unrelated commands", reply("#\n description " + command + " " + a.H3C() + "\n#\nwlan service-template corp\n preshared-key pass-phrase cipher " + secret), "", []wireless.MAC{}},
		{"empty transport", "", "", nil},
		{"delimiters only", reply("#"), "", nil},
		{"echo and prompt", h3c.CommandConfiguration + "\n<AC>", "", nil},
		{"partial timeout", reply("#\n" + command + " " + a.H3C()), failure.CodeTimeout, nil},
		{"truncated at prompt", "#\n" + command + " " + a.H3C() + "\n<AC>", "", nil},
		{"rejected", reply("#\n% Unrecognized command " + secret), "", nil},
		{"pager", reply("#\n---- More ----"), "", nil},
		{"binary", reply("#\n sysname \xff"), "", nil},
		{"missing operand", reply("#\n " + command), "", nil},
		{"invalid operand", reply("#\n" + command + " " + a.H3C() + " " + secret), "", nil},
		{"invalid directive", reply("#\nwlan static-blacklist " + secret), "", nil},
		{"zero", reply("#\n" + command + " 0000-0000-0000"), "", nil},
		{"multicast", reply("#\n" + command + " 0100-5e10-0001"), "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := capture.Output{Command: h3c.CommandConfiguration, Raw: tc.raw, Failure: tc.failure}
			s := h3c.New(h3c.Options{}).Decode(capture.Capture{Outputs: []capture.Output{o}})
			if s.Configuration.Status.Complete() != (tc.want != nil) {
				t.Fatalf("configuration status %s", s.Configuration.Status)
			}
			cfg, ok := s.Config()
			if !ok && tc.want != nil {
				t.Fatal("missing parsed configuration")
			}
			if ok && ((cfg.StaticBlacklist == nil) != (tc.want == nil) || !slices.Equal(cfg.StaticBlacklist, tc.want)) {
				t.Fatalf("static blacklist = %v", cfg.StaticBlacklist)
			}
			if strings.Contains(jsonText(t, s.Configuration), secret) {
				t.Fatal("configuration observation contains a credential")
			}
		})
	}
}
