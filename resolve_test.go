package wireless_test

import (
	"testing"

	"github.com/gatework/wireless"
)

func TestIndex_Resolve(t *testing.T) {
	t.Parallel()
	ix := fleet()
	tests := []struct {
		query      string
		actionable []string
		excluded   int
	}{
		{"192.0.2.10", nil, 2}, // dual AC association plus one historical hint
		{"192.0.2.11", []string{"0200-5e10-0002"}, 0},
		{"alice", nil, 1},
		{"ali", nil, 0}, // substrings never resolve for actions
		{"bob", []string{"0200-5e10-0099"}, 0},
		{"0200-5e10-00aa", []string{"0200-5e10-00aa"}, 0}, // not seen, still blockable
		{"10-000*", nil, 0},
		{"*10-0001", nil, 1},
		{"*10-0002", []string{"0200-5e10-0002"}, 0},
	}
	for _, tc := range tests {
		q, _ := wireless.ParseQuery(tc.query)
		all := ix.Resolve(q)
		act := wireless.Actionable(all)
		var got []string
		for _, a := range act {
			got = append(got, a.MAC.H3C())
		}
		if len(got) != len(tc.actionable) || len(all)-len(act) != tc.excluded {
			t.Errorf("Resolve(%q) = %v (+%d excluded), want %v (+%d)", tc.query, got, len(all)-len(act), tc.actionable, tc.excluded)
			continue
		}
		for i := range got {
			if got[i] != tc.actionable[i] {
				t.Errorf("Resolve(%q)[%d] = %s, want %s", tc.query, i, got[i], tc.actionable[i])
			}
		}
	}
	q, _ := wireless.ParseQuery("0200-5e10-0001")
	if r := ix.Resolve(q); len(r[0].Online) != 2 {
		t.Errorf("online controllers = %v", r[0].Online)
	}
}
