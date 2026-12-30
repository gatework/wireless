//go:build scripted

package cli_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/cli"
)

func TestCollectedHealthReusedAPNeedsIndependentEvidence(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	// Enabling only the AP check isolates the missing fresh witness from
	// the fleet rule, which would independently report reused clients.
	cfg, err := os.ReadFile(l.settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.settings, append(cfg, "policy: policy.yml\n"...), 0600); err != nil {
		t.Fatal(err)
	}
	policy := "only_enabled: true\nrules:\n  wireless.ap_not_running: {enabled: true}\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(l.settings), "policy.yml"), []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path((bootstrap.Env{Home: l.home}).DataRoot(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	l.run(cli.ExitOK, [][]step{fullSweep(t)}, "health", "--collect", "--all")
	args := []string{"health", "--collect", "--all", "--max-age", "10m"}
	doc := decode[health.Report](t, l.run(cli.ExitIncomplete, nil, args...))
	findings := doc.Result.Findings()
	if doc.Status != "partial" || len(findings) != 1 || findings[0].Rule != health.RuleAPNotRunning {
		t.Fatalf("lost the original finding or missing evidence: status=%q findings=%v", doc.Status, findings)
	}
	ref := environment.CollectionRef{Environment: "lab", Module: "wireless", ID: doc.Result.CollectionID}
	rows, err := environment.Outcomes(t.Context(), path, ref)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Rule != string(health.RuleAPNotRunning) {
			continue
		}
		if row.Status != "incomplete" || row.ObservationID != "" {
			t.Fatalf("reused evidence created a fresh decision: %+v", row)
		}
		l.run(cli.ExitFindings, nil, append(args, "--fail-on", "high")...)
		return
	}
	t.Fatal("missing saved AP assessment")
}
