package h3c_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestConfigurationSectionBoundaries(t *testing.T) {
	t.Parallel()
	s := serviceSnapshot("wlan service-template corp\n ssid Corp\n \t\n undo service-template enable\n#\nradius scheme rad\n\n primary authentication 192.0.2.7")
	c, ok := s.Config()
	if !ok || !s.Configuration.Status.Complete() || !c.Templates["corp"].Disabled || len(c.Radius["rad"].Authentication) != 1 {
		t.Fatal("blank lines inside a view discarded service declarations")
	}
	for _, body := range []string{
		"wlan service-template corp\n service-template enable\n\n undo service-template enable",
		"wlan service-template corp\n ssid Corp\n\n wlan static-blacklist mac-address 0200-5e10-0001",
		"domain corp\n authentication lan-access radius-scheme first\n\n authentication lan-access radius-scheme second",
	} {
		s := serviceSnapshot(body)
		cfg, ok := s.Config()
		if !ok || s.Configuration.Status.Complete() || cfg.StaticBlacklist != nil {
			t.Errorf("blank line concealed a misplaced or conflicting statement in %q", body)
		}
	}
}

func TestIncompleteOrAmbiguousBSSInventory(t *testing.T) {
	t.Parallel()
	const row = "AP name: lab\nBSSID: 0200-5e20-0011\nRadio ID: 1\n"
	for _, tc := range []struct {
		body     string
		complete bool
		records  int
	}{
		{"Current BSS number: 0", true, 0},
		{"Bound BSS number: 0\nMax BSS number: 8192", false, 0},
		{h3c.CommandBSS + "\n<AC>", false, 0},
		{row, true, 1},
		{"Current BSS number: 2\n" + row + row, false, 2},
		{"AP name: lab\nBSSID: 0200-5e20-0011\nRadio ID: 2147483648", false, 0},
	} {
		obs := reply(h3c.CommandBSS, tc.body, "").BSS
		if obs.Status.Complete() != tc.complete || len(obs.Facts) != tc.records {
			t.Errorf("got %s with %d BSS rows for %q", obs.Status, len(obs.Facts), tc.body)
		}
	}
}

func TestAssociationRequiresWholeIdentifiers(t *testing.T) {
	t.Parallel()
	const head = "MAC address: 0200-5e10-0001\nAP name: lab\n"
	for _, bad := range []string{"1junk", "-1", "+1", "2147483648"} {
		client := reply(h3c.CommandClients, head+"Radio ID: "+bad+"\nAP ID: "+bad+"\nVLAN ID: "+bad, "").Clients
		if client.Status.Complete() || len(client.Facts) != 1 || client.Facts[0].RadioID != 0 || client.Facts[0].APID != 0 || client.Facts[0].VLAN != 0 {
			t.Errorf("accepted malformed station identifiers %q", bad)
		}
		session := reply(h3c.CommandDot1X, "User "+head+"Radio ID: "+bad+"\nInitial VLAN: "+bad+"\nAuthorization VLAN: "+bad, "").Dot1X
		if session.Status.Complete() || len(session.Facts) != 1 || session.Facts[0].RadioID != 0 || session.Facts[0].InitialVLAN != 0 || session.Facts[0].AuthorizedVLAN != 0 {
			t.Errorf("accepted malformed session identifiers %q", bad)
		}
	}
	if obs := reply(h3c.CommandClients, head+"VLAN ID: 4095", "").Clients; obs.Status.Complete() || obs.Facts[0].VLAN != 0 {
		t.Error("accepted reserved VLAN")
	}
	ap := reply(h3c.CommandAccessPoints, "Maximum supported APs: 50junk\nAP name: lab\nAP ID: 12junk", "")
	if ap.AccessPoints.Facts[0].ID != 0 || ap.Capacity.Max != 0 {
		t.Error("numeric prefix became an AP ID or capacity")
	}
}

func TestStationPeersRequireComparableTime(t *testing.T) {
	t.Parallel()
	const point = "MAC address: 0200-5e10-0001\nAP name: lab-ap\nRadio ID: 1\n"
	const other = "MAC address: 0200-5e10-0002\nAP name: lab-ap\nRadio ID: 1\n"
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	v := h3c.New(h3c.Options{}).ForStation(mac)
	cmd := v.CollectCommands(wireless.DimensionClients)[0]
	for _, offset := range []time.Duration{-time.Hour, -30 * time.Minute, 0, 30 * time.Minute, time.Hour} {
		s := v.Decode(capture.Capture{Outputs: []capture.Output{
			{Command: cmd, Raw: point, RecordedAt: recordedAt},
			{Command: "display wlan client ap lab-ap radio 1 verbose", Raw: point + other, RecordedAt: recordedAt.Add(offset)},
		}})
		if s.Station == nil || !s.Station.Association.Complete() || s.Clients.Facts[0].MAC != mac {
			t.Fatal("independent station evidence lost")
		}
		if offset.Abs() > 30*time.Minute {
			if s.Station.Peers != evidence.StatusPartial || s.Clients.Status.Complete() || len(s.Clients.Facts) != 1 || !s.Clients.ObservedAt.Equal(recordedAt) {
				t.Errorf("joined stale peers at %s", offset)
			}
		} else if !s.Station.Peers.Complete() || len(s.Clients.Facts) != 2 {
			t.Errorf("lost comparable peers at %s", offset)
		}
	}
}

func TestStationReadingsRejectNumericPrefixes(t *testing.T) {
	t.Parallel()
	const head = "MAC address: 0200-5e10-0001\n"
	for _, tc := range []struct {
		body          string
		channel, rssi int
	}{
		{"Channel: 44oops\nRSSI: 10bad\nSleep count: 10bad", 0, 0},
		{"Channel: 6(auto)\nRSSI: 31 dB", 6, 31},
		{"Channel: 44\nRSSI: 20", 44, 20},
		{"Channel: 999\nRSSI: 24dBm", 0, 0},
	} {
		obs := reply(h3c.CommandClients, head+tc.body, "").Clients
		if len(obs.Facts) != 1 || obs.Facts[0].Channel != tc.channel || obs.Facts[0].RSSI != tc.rssi || obs.Facts[0].SleepCount != 0 {
			t.Errorf("invented channel or signal for %q", tc.body)
		}
	}
}

func TestServingBSSIDCannotBecomeWildcard(t *testing.T) {
	t.Parallel()
	const head = "MAC address: 0200-5e10-0001\nAP name: lab\nRadio ID: 1\nBSSID: "
	for _, bad := range []string{"bad", "0100-5e10-0001", "0000-0000-0000"} {
		clients := reply(h3c.CommandClients, head+bad, "").Clients
		sessions := reply(h3c.CommandMAC, "User "+head+bad, "").MAC
		if clients.Status.Complete() || sessions.Status.Complete() || !clients.Facts[0].BSSID.IsZero() || !sessions.Facts[0].BSSID.IsZero() {
			t.Errorf("accepted association with invalid BSSID %q", bad)
		}
	}
	for _, valid := range []string{"Not configured", "N/A", "0200-5e20-0011"} {
		if obs := reply(h3c.CommandClients, head+valid, "").Clients; !obs.Status.Complete() {
			t.Errorf("rejected %q", valid)
		}
	}
}

func TestRuntimeRadioWidthForms(t *testing.T) {
	t.Parallel()
	const radio = "AP name: lab\nRadio 1:\n    Channel bandwidth: "
	for _, width := range []string{"20", "20MHz", "20 MHz", "20/40/80MHz"} {
		r := reply(h3c.CommandAccessPoints, radio+width, "").AccessPoints.Facts[0].Radios[0]
		mhz, known := r.FixedBandwidth()
		if r.Bandwidth != width || (width == "20/40/80MHz" && known) || (width != "20/40/80MHz" && (!known || mhz != 20)) {
			t.Errorf("width %q converted to %d (%v)", width, mhz, known)
		}
	}
}
