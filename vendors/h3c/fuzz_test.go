package h3c_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/vendors/h3c"
)

// FuzzDecode feeds arbitrary text to every parser; decoding must never
// panic and must never return more clients than there are lines.
func FuzzDecode(f *testing.F) {
	for _, name := range fixtures {
		body, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(body))
	}
	f.Add("MAC address : \n : \nRadio 1:\n    : x\n")
	f.Add("#\nwlan ap \u00a0\n#\nreturn")
	f.Add("MAC address: 0200-5e10-0001\nSpeed: NaN/1 Mbps")
	f.Add("Total entries: 0\nTotal entries: 0")
	f.Add("display wlan blacklist static\n<AC>\n<AC>")
	f.Add("MAC address: 0200-5e10-0001\nOnline time: 2hours\nOnline time: 1second\n<AC>")
	f.Add("#\nportal web-server lab\n url https://example.invalid/login?token=fixture\n#\nreturn")
	v := h3c.New(h3c.Options{})
	target, _ := wireless.ParseMAC("0200-5e10-0001")
	f.Fuzz(func(t *testing.T, text string) {
		c := capture.Capture{Host: netip.MustParseAddr("198.51.100.1"), Prompt: "<AC>"}
		for _, command := range v.CollectCommands() {
			c.Outputs = append(c.Outputs, capture.Output{Command: command, Raw: text, RecordedAt: recordedAt})
		}
		s := v.Decode(c)
		lines := strings.Count(text, "\n") + 1
		for _, dim := range wireless.Dimensions() {
			status, n, _ := s.Observed(dim)
			if !status.Valid() || n > lines || !status.Usable() && n != 0 {
				t.Fatalf("%s status %s, %d facts from %d lines", dim, status, n, lines)
			}
		}
		if _, err := json.Marshal(s); err != nil {
			t.Fatalf("unencodable snapshot: %v", err)
		}
		_, _ = v.RoamTrack(t.Context(), capture.Output{Raw: text})
		_, _ = v.StaticBlacklist(t.Context(), capture.Output{Raw: text})
		state, err := v.Observe(action.KindKick, target, text)
		if err == nil && (state.Digest == "" || state.Online < 0 || !state.Present && state.OnlineKnown) {
			t.Fatal("inconsistent association evidence")
		}
	})
}
