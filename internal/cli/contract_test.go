package cli

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/term"
)

func TestOperationVariants(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id   string
		args []string
	}{
		{"lookup", []string{"--offline", "192.0.2.10"}},
		{"find.live", []string{"find", "--live", "--offline", "192.0.2.10"}},
		{"collect.preview", []string{"collect", "--dry-run"}},
		{"health.collect", []string{"health", "--collect", "--max-age=-1s"}},
		{"change.plan", []string{"change", "--plan", "--action", "kick", "--save", "192.0.2.1"}},
		{"change.verify", []string{"change", "--verify", "invalid"}},
		{"watch", []string{"watch"}},
		{"status", []string{"status", "--cache-dir="}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			t.Parallel()
			for _, format := range [][]string{{"--json"}, {"--format", "json"}} {
				var stdout, stderr bytes.Buffer
				env := Env{Home: t.TempDir(), Stdout: &stdout, Stderr: &stderr, Now: time.Now}
				code := Run(t.Context(), slices.Concat(tc.args, format), env)
				var doc struct {
					Schema        string
					Operation     string
					RequestID     string `json:"request_id"`
					ResultVersion int    `json:"result_version"`
					Status        string
				}
				if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil || doc.Schema != term.OperationSchema || doc.RequestID == "" || doc.Operation != "wireless."+tc.id || doc.ResultVersion != ResultVersion(tc.id) || code != term.ExitStatus(doc.Status) {
					t.Fatalf("%v: %v code=%d out=%s stderr=%s", format, err, code, stdout.Bytes(), stderr.Bytes())
				}
				if (tc.id == "watch" || tc.id == "status") && code != term.ExitUsage {
					t.Fatalf("accepted invalid arguments: %s", stdout.Bytes())
				}
			}
		})
	}
}
