//go:build scripted

package cli_test

import (
	"database/sql"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/cli"
)

func TestCollectedHealthPublishesExactRuleOutcomes(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	all := fullSweep(t)
	got := decode[health.Report](t, l.run(cli.ExitOK, [][]step{all}, "health", "--collect", "--all")).Result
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
		// This lab has two clients, below the five-client coverage threshold.
		// An empty finding list therefore cannot supply a passing assessment.
		var coverage string
		if err := db.QueryRow("SELECT status FROM v1_findings WHERE collection_id=? AND rule=?", got.CollectionID, string(health.RuleCoverageHole)).Scan(&coverage); err != nil {
			return err
		}
		if coverage != "unobserved" {
			t.Errorf("insufficient coverage samples recorded as %q", coverage)
		}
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

func TestCollectedHealthReuseNeedsNewFleetEvidence(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	l.run(cli.ExitOK, [][]step{fullSweep(t)}, "collect", "--all")
	l.run(cli.ExitOK, nil, "health")
	doc := decode[health.Report](t, l.run(cli.ExitIncomplete, nil, "health", "--collect", "--all", "--max-age", "10m"))
	if doc.Status != "partial" || doc.Result.CollectionID == "" || len(doc.Result.Controllers) != 1 {
		t.Fatalf("expected a partial assessment for a new collection: %+v", doc)
	}
	rules := doc.Result.Controllers[0].Assessment.Rules
	if !slices.ContainsFunc(rules, func(rule assess.RuleOutcome) bool {
		return rule.Rule == health.RuleDuplicateMAC && rule.State == assess.RuleSkipped &&
			rule.Reason == assess.ReasonInsufficientEvidence && slices.Contains(rule.Missing, health.DimensionFleetClients)
	}) {
		t.Fatalf("reused client table cannot witness the fleet check: %+v", rules)
	}
}

func TestCollectedHealthInspectionRoundTrip(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	collect := func() string {
		t.Helper()
		doc := decode[health.Report](t, l.run(cli.ExitOK, [][]step{fullSweep(t)}, "health", "--collect", "--all"))
		return doc.Result.CollectionID
	}
	before, after := collect(), collect()
	rule := string(health.RuleRadioBusy)
	saved := decode[inspect.Page[inspect.Transition]](t, l.run(cli.ExitOK, nil, "inspect", "risk", "compare", "--before", before, "--after", after, "--rule", rule)).Result
	if len(saved.Rows) != 1 || saved.Rows[0].State != "persistent" || len(saved.Observations) != 2 {
		t.Fatalf("lost saved decisions: %+v", saved)
	}
	auto := decode[inspect.Page[inspect.Transition]](t, l.run(cli.ExitOK, nil, "inspect", "risk", "compare", "--rule", rule, "--select", "id=ac1")).Result
	if auto.Scope.Before != before || auto.Scope.After != after || auto.Scope.Environment != "lab" ||
		len(auto.Rows) != 1 || auto.Rows[0].State != "persistent" || auto.Rows[0].Object != saved.Rows[0].Object {
		t.Fatalf("automatic comparison diverged from pinned decisions: %+v", auto)
	}
	actual := decode[inspect.Page[inspect.Finding]](t, l.run(cli.ExitOK, nil, "inspect", "risk", "list", "--collection-id", after, "--rule", rule)).Result
	if len(actual.Rows) != 1 || actual.Rows[0].Object != saved.Rows[0].Object || actual.Rows[0].Measurement == nil || actual.Rows[0].Measurement.Value != 82 || !slices.Contains(actual.Rows[0].EvidenceRefs, saved.Rows[0].After.ObservationID) {
		t.Fatalf("reassessment lost the object or its witness: %+v", actual)
	}
}

func TestHealthPreviewAndReusedPair(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	l.run(cli.ExitOK, nil, "health", "--collect", "--dry-run", "--all")
	l.run(cli.ExitOK, [][]step{fullSweep(t)}, "health", "--collect", "--all")
	l.run(cli.ExitIncomplete, nil, "inspect", "risk", "compare")
	l.run(cli.ExitIncomplete, nil, "health", "--collect", "--all", "--max-age", "10m")
	code, text, diag := labRun(t, l.home, "inspect", "risk", "compare", "--settings", l.settings)
	if code != cli.ExitIncomplete || !strings.Contains(text, "独立证据") || !strings.Contains(text, "inspect assessment list") || strings.Contains(text, "已恢复") {
		t.Fatalf("reused observations should not establish two samples: %d %s %s", code, text, diag)
	}
}

func TestCollectedEchoRecoveryRequiresMeasuredCounters(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	path, err := environment.Path((bootstrap.Env{Home: l.home}).DataRoot(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	const requests = "Echo requests                 : 10000"
	const losses = "Lost echo responses           : 300"
	collect := func(req, lost string, exit int) []assess.Observation {
		t.Helper()
		steps := fullSweep(t)
		repl := strings.NewReplacer(requests, req, losses, lost)
		for i := range steps {
			steps[i].Send = repl.Replace(steps[i].Send)
		}
		doc := decode[health.Report](t, l.run(exit, [][]step{steps}, "health", "--collect", "--all"))
		ref := environment.CollectionRef{Environment: "lab", Module: "wireless", ID: doc.Result.CollectionID}
		rows, err := environment.Outcomes(t.Context(), path, ref)
		if err != nil {
			t.Fatal(err)
		}
		rows = slices.DeleteFunc(rows, func(row assess.Observation) bool { return row.Rule != string(health.RuleAPEchoLoss) })
		if len(rows) != 1 || rows[0].ObservationID == "" || rows[0].ObservedAt.IsZero() || rows[0].Policy == "" {
			t.Fatalf("missing echo witness: %+v", rows)
		}
		return rows
	}
	before := collect(requests, losses, cli.ExitOK)
	if before[0].Status != "fail" {
		t.Fatal("missing initial echo failure")
	}
	const zero = "Lost echo responses : 0"
	for _, tc := range []struct{ name, req, lost string }{
		{"zero", requests, zero},
		{"lost missing", requests, ""},
		{"requests missing", "", zero},
		{"unknown", requests, "Lost echo responses : N/A"},
		{"negative", requests, "Lost echo responses : -1"},
		{"impossible", requests, "Lost echo responses : 10001"},
		{"short sample", "Echo requests : 10", zero},
		{"conflict", requests, losses + "\n" + zero},
		{"malformed", requests, "Lost echo responses : 0oops"},
	} {
		exit, want := cli.ExitIncomplete, "incomparable"
		if tc.name == "zero" {
			exit, want = cli.ExitOK, "resolved"
		}
		after := collect(tc.req, tc.lost, exit)
		if !after[0].ObservedAt.After(before[0].ObservedAt) || after[0].ObservationID == before[0].ObservationID ||
			after[0].Policy != before[0].Policy {
			t.Fatalf("%s did not preserve comparable receipt metadata", tc.name)
		}
		changes := assess.Compare(before, after)
		if len(changes) == 0 {
			t.Fatalf("%s: missing comparison", tc.name)
		}
		for _, change := range changes {
			if change.State != want {
				t.Errorf("%s: got %s want %s", tc.name, change.State, want)
			}
		}
	}
}
