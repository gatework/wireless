//go:build scripted

package cli_test

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/cli"
)

func TestCollectedHealthPublishesExactRuleOutcomes(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	all := fullSweep(t)
	got := decode[health.Report](t, l.run(cli.ExitOK, [][]step{all}, "health", "--collect")).Result
	if got.CollectionID == "" || len(got.Controllers) != 1 {
		t.Fatalf("report %+v", got)
	}
	path, err := environment.Path((bootstrap.Env{Home: l.home}).DataRoot(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := environment.Outcomes(t.Context(), path, environment.CollectionRef{Environment: "lab", Module: "wireless", ID: got.CollectionID})
	if err != nil {
		t.Fatal(err)
	}
	var aps int
	for _, row := range rows {
		if row.Rule == string(health.RuleAPNotRunning) && strings.HasPrefix(row.Subject, "ap:") && row.ObservationID != "" && row.Policy != "" && !row.ObservedAt.IsZero() {
			aps++
		}
	}
	if aps < 1 {
		t.Fatalf("missing witnessed access point: %+v", rows)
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
