package cli

import (
	"slices"
	"testing"

	"github.com/gatework/wireless"
)

func TestSessionFilterZero(t *testing.T) {
	t.Parallel()
	var filter sessionFilter
	if !filter.match(&wireless.AuthSession{Kind: wireless.AuthDot1X}) {
		t.Fatal("zero filter rejected a session")
	}
}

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
		{"below minimum", "1", -1, false},
		{"minimum", "1", 1, true},
		{"gap", "100-102,104", 103, false},
		{"max valid VLAN", "4094", 4094, true},
		{"reserved VLAN", "4095", 4095, false},
		{"missing VLAN", "0", 0, false},
		{"truncated VLAN must not match", "20", 65556, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var filter sessionFilter
			if err := filter.vlans.UnmarshalText([]byte(tc.filter)); err != nil {
				t.Fatal(err)
			}
			if got := filter.match(&wireless.AuthSession{AuthorizedVLAN: tc.vlan}); got != tc.want {
				t.Fatalf("VLAN %d, filter %q: got %v, want %v", tc.vlan, tc.filter, got, tc.want)
			}
		})
	}
}

func TestSessionFilterViews(t *testing.T) {
	t.Parallel()
	first := &wireless.Snapshot{Controller: wireless.Controller{Name: "AC-1"}}
	second := &wireless.Snapshot{Controller: wireless.Controller{Name: "AC-2"}}
	first.Dot1X.Facts = []wireless.AuthSession{{Username: "Alice"}, {Username: "Bob"}}
	first.MAC.Facts = []wireless.AuthSession{{Username: "ALICE"}}
	second.Dot1X.Facts = []wireless.AuthSession{{Username: "alice"}}
	snapshots := []*wireless.Snapshot{first, second}
	filter := sessionFilter{user: "alice"}
	got := filter.views(snapshots)
	want := []wireless.SessionView{
		{Controller: first.Controller, Session: &first.Dot1X.Facts[0]},
		{Controller: first.Controller, Session: &first.MAC.Facts[0]},
		{Controller: second.Controller, Session: &second.Dot1X.Facts[0]},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("matched sessions = %v, want %v", got, want)
	}
	filter.user = "absent"
	if got := filter.views(snapshots); got != nil {
		t.Fatalf("no matches: got %v, want nil", got)
	}
}
