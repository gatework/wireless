package associations

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/wireless"
)

func TestAuthorizationRequiresOneMatchingSession(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0)
	client := wireless.Client{MAC: wireless.MAC{2, 0, 0, 0, 0, 1}, BSSID: wireless.MAC{2, 0, 0, 0, 0, 2}, RadioID: 1, APName: "lab", SSID: "staff", AKM: "802.1x"}
	valid := wireless.AuthSession{Kind: wireless.AuthDot1X, MAC: client.MAC, BSSID: client.BSSID, RadioID: client.RadioID, APName: client.APName, SSID: client.SSID, ObservedAt: now, AuthorizedVLAN: 10}
	client.Username, client.IPv4 = "alice", netip.MustParseAddr("192.0.2.10")
	valid.Username, valid.IPv4 = client.Username, client.IPv4
	otherUser, otherIP := valid, valid
	otherUser.Username = "bob"
	otherIP.IPv4 = netip.MustParseAddr("192.0.2.20")
	otherRadio, otherBSS, otherKind, old := valid, valid, valid, valid
	otherRadio.RadioID = 2
	otherBSS.BSSID[5] = 3
	otherKind.Kind = wireless.AuthMAC
	old.ObservedAt = now.Add(-time.Hour)
	for _, tc := range []struct {
		name       string
		candidates []*wireless.AuthSession
		gap        string
	}{
		{"radio", []*wireless.AuthSession{&otherRadio}, "conflicting_authorization"},
		{"bssid", []*wireless.AuthSession{&otherBSS}, "conflicting_authorization"},
		{"kind", []*wireless.AuthSession{&otherKind}, "conflicting_authorization"},
		{"username", []*wireless.AuthSession{&otherUser}, "conflicting_authorization"},
		{"address", []*wireless.AuthSession{&otherIP}, "conflicting_authorization"},
		{"ambiguous", []*wireless.AuthSession{&valid, &valid}, "ambiguous_authorization"},
		{"time", []*wireless.AuthSession{&old}, "authorization_time_unverified"},
		{"unique", []*wireless.AuthSession{&otherRadio, &valid, &otherKind}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st := stationEvidence(client, tc.candidates, now)
			if st.SessionGap != tc.gap || tc.gap != "" && len(st.Sessions) != 0 || tc.gap == "" && (len(st.Sessions) != 1 || st.Sessions[0].AuthorizedVLAN != 10) {
				t.Fatalf("%+v", st)
			}
		})
	}
}
