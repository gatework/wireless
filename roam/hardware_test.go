package roam_test

import (
	"testing"
	"time"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

func TestSameNameReplacedHardware(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	a := roam.Observation{Host: "ac", MAC: wireless.MAC{2, 1}, AP: "hq", APID: 1, SSID: "staff", At: time.Unix(3600, 0), Tunnel: roam.TunnelEvidence{MAC: wireless.MAC{2, 2}, Serial: "LAB-A"}}
	for _, tc := range []struct {
		name       string
		mac        wireless.MAC
		serial     string
		continuity bool
	}{
		{"different_serial", a.Tunnel.MAC, "LAB-B", false},
		{"different_mac", wireless.MAC{2, 3}, a.Tunnel.Serial, false},
		{"missing", wireless.MAC{}, "", true},
		{"same", a.Tunnel.MAC, a.Tunnel.Serial, true},
	} {
		b := a
		b.At, b.Online, b.Tunnel.MAC, b.Tunnel.Serial = a.At.Add(5*time.Minute), 30*time.Second, tc.mac, tc.serial
		track := p.Analyze([]roam.Observation{a, b})
		if p.Continuous(a, b) != tc.continuity || (len(track.Events) > 0) != tc.continuity || track.Insufficient == tc.continuity {
			t.Errorf("%s continuity=%t events=%d insufficient=%v", tc.name, p.Continuous(a, b), len(track.Events), track.Insufficient)
		}
		other := a
		other.AP, other.APID, other.At = "west", 2, a.At.Add(2*time.Minute)
		if track = p.Analyze([]roam.Observation{a, other, b}); (track.PingPong != nil) != tc.continuity {
			t.Errorf("%s bounce=%v", tc.name, track.PingPong)
		}
	}
}
