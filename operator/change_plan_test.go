package operator

import (
	"slices"
	"strings"
	"testing"

	op "github.com/gatework/netops/v2/operator"
)

func TestChangePlanContract(t *testing.T) {
	t.Parallel()
	for _, catalog := range [][]op.Operation{Operations(), OperationsForEnvironment("lab", t.TempDir())} {
		i := slices.IndexFunc(catalog, func(o op.Operation) bool { return o.ID == "wireless.change.plan" })
		if i < 0 {
			t.Fatal("missing change.plan")
		}
		check := op.InputValidator(catalog[i].InputSchema)
		for _, tc := range []struct {
			args  map[string]any
			valid bool
		}{
			{map[string]any{"target": "alice", "action": "block", "save": true, "ticket": "CHG-123"}, true},
			{map[string]any{"target": "alice", "action": "kick"}, true},
			{map[string]any{"target": "alice", "action": "kick", "save": true}, false},
			{map[string]any{"target": "alice", "action": "kick", "save": false}, false},
			{map[string]any{"target": "alice", "action": "block", "ticket": " trailing "}, false},
			{map[string]any{"target": "alice", "action": "block", "ticket": "line\nbreak"}, false},
			{map[string]any{"target": "alice", "action": "block", "ticket": strings.Repeat("x", 129)}, false},
			{map[string]any{"targets": []any{"--apply"}, "action": "block"}, false},
			{map[string]any{"target": " ", "action": "block"}, false},
			{map[string]any{"target": "x", "targets": slices.Repeat([]string{"alice"}, 500), "action": "block"}, false},
		} {
			if err := check(tc.args); (err == nil) != tc.valid {
				t.Errorf("plan args %+v valid=%v, err=%v", tc.args, tc.valid, err)
			}
		}
	}
}
