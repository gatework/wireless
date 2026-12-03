//go:build scripted

package cli_test

import (
	"database/sql"
	"testing"

	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/store/environment"

	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestCollectedHealthPublishesExactRuleOutcomes(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	all := session(
		answer(t, h3c.CommandClients, "clients.txt"), answer(t, h3c.CommandDot1X, "dot1x.txt"),
		answer(t, h3c.CommandMAC, "mac.txt"), answer(t, h3c.CommandAccessPoints, "aps.txt"),
		answer(t, h3c.CommandBSS, "bss.txt"), answer(t, h3c.CommandConflicts, "conflicts.txt"),
		answer(t, h3c.CommandBlocked, "blocked.txt"), answer(t, h3c.CommandConfiguration, "config.txt"),
	)
	got := decode[health.Report](t, l.run(cli.ExitOK, [][]step{all}, "health", "--collect")).Result
	if got.CollectionID == "" || len(got.Controllers) != 1 {
		t.Fatalf("report %+v", got)
	}
	path, err := environment.Path((bootstrap.Env{Home: l.home}).DataRoot(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	err = environment.Read(t.Context(), path, func(db *sql.DB) error {
		var total, failed, skipped int
		err := db.QueryRow("SELECT count(*),sum(status='fail'),sum(status='skipped') FROM v1_findings WHERE collection_id=?", got.CollectionID).Scan(&total, &failed, &skipped)
		if err == nil && (total != len(got.Controllers[0].Assessment.Rules) || failed == 0 || skipped == 0) {
			t.Errorf("persisted %d rules, %d findings, %d missing/partial", total, failed, skipped)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
