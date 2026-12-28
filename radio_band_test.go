package wireless_test

import (
	"testing"

	"github.com/gatework/wireless"
)

func TestRadioReportedBand(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]wireless.Band{
		"802.11ax(5GHz)":      wireless.Band5G,
		"802.11be ( 6 GHz )":  wireless.Band6G,
		"802.11gn(2.4GHz)":    wireless.Band2G4,
		" 802.11AX  2.4 ghz ": wireless.Band2G4,
		"5 GHz":               wireless.Band5G,
		"6GHZ":                wireless.Band6G,
		"(2.4 GHz)":           wireless.Band2G4,
	} {
		r := wireless.Radio{Type: raw, Channel: 1}
		if got := r.ReportedBand(); got != want {
			t.Errorf("%q: got %v, want %v", raw, got, want)
		}
	}
	for _, raw := range []string{
		"", "802.11ax", "GHz", "2.4", "5G", "bad15GHz", "12.4GHz", "5GHzx", "5Ghz+6GHz",
		"802.11ax5GHz", "802.11ax(5GHz", "802.11ax(5GHz) extra", "802.11ax(5GHz/6GHz)",
		"802.11ax (5GHz) (6GHz)", "5/6GHz", "802.11ax(5/6 GHz)", "802.11ax(5GHz) 5GHz",
	} {
		r := wireless.Radio{Type: raw, Channel: 36}
		if got := r.ReportedBand(); got != wireless.BandUnset {
			t.Errorf("unverified type %q produced %s", raw, got)
		}
	}
}
