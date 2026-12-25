package cli

import (
	"testing"

	"github.com/gatework/netops/set"

	"github.com/gatework/wireless"
)

func TestSessionFilterVLAN(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, filter string
		vlan         int
		want         bool
	}{
		{"unfiltered missing VLAN", "", 0, true},
		{"unfiltered session", "", 400, true},
		{"merged ranges", "100-102,101-104,204", 104, true},
		{"gap", "100-102,104", 103, false},
		{"max valid VLAN", "4094", 4094, true},
		{"reserved VLAN", "4095", 4095, false},
		{"missing VLAN", "0", 0, false},
		{"truncated VLAN must not match", "20", 65556, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ids, err := set.Parse[uint16](tc.filter)
			if err != nil {
				t.Fatal(err)
			}
			filter := sessionFilter{vlans: ids}
			if got := filter.match(&wireless.AuthSession{AuthorizedVLAN: tc.vlan}); got != tc.want {
				t.Fatalf("VLAN %d, filter %q: got %v, want %v", tc.vlan, tc.filter, got, tc.want)
			}
		})
	}
}

func TestSessionFilterZeroValue(t *testing.T) {
	t.Parallel()
	var filter sessionFilter
	if !filter.match(&wireless.AuthSession{Kind: wireless.AuthDot1X}) {
		t.Fatal("zero-value filter must include sessions with no reported VLAN")
	}
}
