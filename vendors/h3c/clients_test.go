package h3c_test

import (
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestAddressEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, row string
		v4, v6    wireless.AddressState
		code      string
		line      int
	}{
		{"dual stack", "IPv4 address: 192.0.2.2\nIPv6 address: 2001:db8::1", wireless.AddressPresent, wireless.AddressPresent, "", 0},
		{"omitted", "", wireless.AddressUnknown, wireless.AddressUnknown, "", 0},
		{"explicit absence", "IPv4 address: N/A\nIPv6 address: ::", wireless.AddressAbsent, wireless.AddressAbsent, "", 0},
		{"unspecified", "IPv4 address: 0.0.0.0", wireless.AddressAbsent, wireless.AddressUnknown, "", 0},
		{"malformed", "IPv4 address: bad", wireless.AddressInvalid, wireless.AddressUnknown, "invalid_ipv4", 3},
		{"wrong family", "IPv4 address: 2001:db8::1", wireless.AddressInvalid, wireless.AddressUnknown, "invalid_ipv4", 3},
		{"scoped", "IPv6 address: fe80::1%local", wireless.AddressUnknown, wireless.AddressScoped, "", 0},
		{"multicast", "IPv4 address: 224.0.0.1", wireless.AddressInvalid, wireless.AddressUnknown, "invalid_ipv4", 3},
		{"duplicate", "IPv4 address: 192.0.2.1\nIPv4 address: 192.0.2.2", wireless.AddressInvalid, wireless.AddressUnknown, "duplicate_ipv4", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := h3c.New(h3c.Options{}).Decode(capture.Capture{Outputs: []capture.Output{
				{Command: h3c.CommandClients, RecordedAt: recordedAt, Raw: "Total number of clients: 1\nMAC address: 0200-0000-0001\n" + tc.row + "\n"},
				{Command: h3c.CommandDot1X, RecordedAt: recordedAt, Raw: "Total connections: 1\nUser MAC address: 0200-0000-0001\n" + tc.row + "\n"},
			}})
			if len(s.Clients.Facts) != 1 || len(s.Dot1X.Facts) != 1 {
				t.Fatalf("lost fact: %+v %+v", s.Clients, s.Dot1X)
			}
			c, a := s.Clients.Facts[0], s.Dot1X.Facts[0]
			if c.IPv4Status() != tc.v4 || c.IPv6State != tc.v6 || a.IPv4State != tc.v4 || a.IPv6State != tc.v6 || c.IPv4 != a.IPv4 || c.IPv6 != a.IPv6 || c.IPv4.IsValid() != (tc.v4 == wireless.AddressPresent) || c.IPv6.IsValid() != (tc.v6 == wireless.AddressPresent) {
				t.Fatalf("bad address state: %+v %+v", c, a)
			}
			for _, dim := range []evidence.Dimension{wireless.DimensionClients, wireless.DimensionDot1X} {
				status, _, issues := s.Observed(dim)
				if tc.code == "" {
					if !status.Complete() {
						t.Fatalf("unexpected %s issues: %+v", dim, issues)
					}
				} else if status != evidence.StatusComplete || len(issues) != 1 || issues[0].Code != tc.code || issues[0].Source == nil || issues[0].Source.Line != tc.line {
					t.Fatalf("%s status %s issues %+v", dim, status, issues)
				}
			}
		})
	}
}
