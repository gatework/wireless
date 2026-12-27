package h3c_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/vendors/h3c"
)

func reply(command, raw string, code failure.Code) *wireless.Snapshot {
	o := capture.Output{Command: command, Raw: raw, RecordedAt: recordedAt, Failure: code}
	return h3c.New(h3c.Options{}).Decode(capture.Capture{Outputs: []capture.Output{o}})
}

func TestObservationEvidence(t *testing.T) {
	t.Parallel()
	const row = "MAC address: 0200-5e10-0001\nUsername: alice\n"
	for _, tc := range []struct {
		name        string
		raw         string
		code        failure.Code
		status      evidence.Status
		facts, line int
	}{
		{"oversize", strings.Repeat("\n", parse.DefaultMaxLines+1), "", evidence.StatusFailed, 0, 0},
		{"invalid mac", "MAC address: bad", "", evidence.StatusPartial, 0, 1},
		{"rejected", "Error: rejected", "", evidence.StatusFailed, 0, 1},
		{"rejected with data", row, failure.CodeRejected, evidence.StatusFailed, 0, 0},
		{"no answer", "", failure.CodeTimeout, evidence.StatusFailed, 0, 0},
		{"partial transport", row, failure.CodeTimeout, evidence.StatusPartial, 1, 0},
		{"truncated", h3c.CommandClients + "\n" + row, "", evidence.StatusPartial, 1, 0},
		{"pager", row + "---- More ----", "", evidence.StatusPartial, 1, 3},
		{"garbage", row + "broken row", "", evidence.StatusPartial, 1, 3},
		{"unknown header", "Station number: 10\n", "", evidence.StatusPartial, 0, 1},
		{"missing row", "Total number of clients: 1\n", "", evidence.StatusPartial, 0, 1},
		{"invalid count", "Total number of clients: 1abc\n" + row, "", evidence.StatusPartial, 1, 1},
		{"duplicate count", "Total number of clients: 1\nTotal number of clients: 1\n" + row, "", evidence.StatusPartial, 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := reply(h3c.CommandClients, tc.raw, tc.code).Clients
			if got.Status != tc.status || len(got.Facts) != tc.facts || len(got.Issues) == 0 {
				t.Fatalf("status=%s facts=%d issues=%v", got.Status, len(got.Facts), got.Issues)
			}
			want := evidence.SourceRef{Command: h3c.CommandClients, Digest: evidence.DigestString(tc.raw), Line: tc.line}
			if ref := got.Issues[0].Source; ref == nil || *ref != want {
				t.Fatalf("source %v, want %v", ref, want)
			}
		})
	}
}

func TestTableCompleteness(t *testing.T) {
	t.Parallel()
	const bss = "Current BSS number: 40\n AP name: AP-1\n BSSID: 0200-5e20-0011\n Radio ID: 1\n"
	if got := reply(h3c.CommandBSS, bss, "").BSS; got.Status != evidence.StatusPartial || len(got.Facts) != 1 || got.Issues[0].Code != "count_mismatch" {
		t.Fatalf("bss: %+v", got)
	}
	if got := reply(h3c.CommandBSS, "AP name: AP-1\nBSSID: bad", "").BSS; got.Status.Complete() || len(got.Facts) > 0 {
		t.Fatalf("bad bss: %+v", got)
	}
	for _, raw := range []string{"% Unrecognized command", "Total entries: 1\nbad row", "Total entries: abc", "Total entries: 0\nTotal entries: 0"} {
		if got := reply(h3c.CommandBlocked, raw, "").Blocked; got.Status.Complete() {
			t.Fatalf("accepted %q as a complete block list", raw)
		}
	}
	v := h3c.New(h3c.Options{})
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	for _, raw := range []string{"Total entries: 0\nTotal entries: 0", "Total entries: 9\nTotal entries: 0"} {
		if _, err := v.Observe(action.KindBlock, mac, raw); err == nil {
			t.Fatalf("accepted duplicate total %q", raw)
		}
	}
	for _, raw := range []string{
		"Total number of clients: 1\nTotal number of clients: 1\nMAC address: " + mac.H3C(),
		"Total number of clients: 1x\nMAC address: " + mac.H3C(),
		"MAC address: " + mac.H3C() + "\nTotal number of clients: 0",
	} {
		if _, err := v.Observe(action.KindKick, mac, raw); err == nil {
			t.Fatalf("accepted invalid station readback: %q", raw)
		}
	}
}

func TestMeasurements(t *testing.T) {
	t.Parallel()
	const ap = "AP name: AP-1\nRadio 1:\n    State: Up\n"
	for _, tc := range []struct {
		usage string
		known bool
	}{
		{"", false}, {"    Channel usage(%): N/A", false}, {"    Channel usage(%): 101", false}, {"    Channel usage(%): 0", true},
	} {
		r := reply(h3c.CommandAccessPoints, ap+tc.usage, "").AccessPoints.Facts[0].Radios[0]
		if r.Measured() != tc.known {
			t.Fatalf("%q measured=%t", tc.usage, r.Measured())
		}
	}
	const client = "MAC address: 0200-5e10-0001\n"
	c := reply(h3c.CommandClients, client+"Rx/Tx rate: 1/2 Gbps\nSpeed: 1/2 Mbps", "").Clients.Facts[0]
	if c.RxRate != 1000 || c.TxRate != 2000 || c.RxKbps != 1000 || c.TxKbps != 2000 {
		t.Fatalf("unit conversion %+v", c)
	}
	for _, rate := range []string{"NaN/2 Mbps", "1/Inf Mbps", "1/2 XYbps", "-1/2 Mbps", "1/1e308 Gbps"} {
		obs := reply(h3c.CommandClients, client+"Rx/Tx rate: "+rate, "").Clients
		if _, err := json.Marshal(obs); err != nil || obs.Status.Complete() {
			t.Fatalf("bad rate %q status %s: %v", rate, obs.Status, err)
		}
	}
}

func TestCaptureTime(t *testing.T) {
	t.Parallel()
	const cfg = "#\n clock timezone controller add 08:00:00\n#\nreturn\n"
	base := h3c.New(h3c.Options{})
	v := base.WithCaptureLocation(t.Context(), capture.Capture{Outputs: []capture.Output{{Command: h3c.CommandConfiguration, Raw: cfg}}})
	o := capture.Output{Raw: "Total entries: 1\n0200-5e20-0011 2026-11-13 11:55:00 00hr 02min 30sec 192.0.2.1 1 ap1"}
	for _, tc := range []struct {
		vendor *h3c.Vendor
		hour   int
	}{{base, 11}, {v, 3}} {
		r, err := tc.vendor.RoamTrack(t.Context(), o)
		if err != nil || len(r) != 1 || r[0].CreatedAt.UTC().Hour() != tc.hour {
			t.Fatalf("%+v %v", r, err)
		}
	}
	const row = "192.0.2.1 0200-5e10-0001/2 0200-5e10-0002/3 02-29 12:34:56"
	s := reply(h3c.CommandConflicts, row, "")
	if got := s.Conflicts.Facts[0].At; !got.Equal(time.Date(2024, 2, 29, 12, 34, 56, 0, time.UTC)) {
		t.Fatal(got)
	}
}

func TestInvalidAPHeader(t *testing.T) {
	t.Parallel()
	s := reply(h3c.CommandConfiguration, "#\nwlan ap \u00a0\n#\nreturn", "")
	if s.Configuration.Status.Complete() {
		t.Fatal("empty AP header accepted")
	}
}

func TestConfigurationScopeAndRejection(t *testing.T) {
	t.Parallel()
	s := reply(h3c.CommandConfiguration, "% Rejected", "")
	if s.Configuration.Status != evidence.StatusFailed || len(s.Configuration.Facts) > 0 {
		t.Fatal("device rejection became usable configuration")
	}
	const config = `#
domain default enable domain1
#
wlan ap-group floor
  ap LAB-1
  ap-model MODEL
    radio 1
      max-power 8
    another-view
      max-power 25
#
return`
	s = reply(h3c.CommandConfiguration, config, "")
	cfg, ok := s.Config()
	if !ok || !s.Configuration.Status.Complete() || cfg.DefaultDomain != "domain1" || cfg.PolicyFor("", "MODEL", "LAB-1", 1).MaxPower != 8 {
		t.Fatal("configuration crossed a section boundary")
	}
}

func TestConflictingAPAndBindingEvidence(t *testing.T) {
	t.Parallel()
	s := reply(h3c.CommandAccessPoints, "Total number of APs: 2\nAP name : lab\nAP ID : 1\nAP name : lab\nAP ID : 2\n", "")
	if s.AccessPoints.Status != evidence.StatusPartial || !s.AmbiguousIdentity(wireless.DimensionAccessPoints) {
		t.Fatal("duplicate AP names were accepted")
	}
	for _, text := range []string{
		"wlan ap lab model A\n radio 1\n  service-template staff vlan 4095",
		"wlan ap lab model A\n#\nwlan ap lab model B",
		"wlan ap-group west\n ap lab\n#\nwlan ap-group east\n ap lab",
	} {
		got := reply(h3c.CommandConfiguration, "#\n"+text+"\n#\nreturn", "")
		if got.Configuration.Status.Complete() {
			t.Fatal("unverified configuration accepted")
		}
	}
}
