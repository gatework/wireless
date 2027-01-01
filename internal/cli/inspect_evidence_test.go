package cli_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/cli"
)

type missingEvidence struct {
	Schema, Operation, Status string
	RequestID                 string `json:"request_id"`
	ResultVersion             int    `json:"result_version"`
	Result                    json.RawMessage
	Issues                    []struct {
		Code, Field, Reason string
		Exit                int `json:"exit_code"`
	}
	Evidence []json.RawMessage
	Actions  []struct{ Command, Effect string } `json:"next_actions"`
}

func evidenceFailure(t *testing.T, home, operation, field, reason string, args ...string) missingEvidence {
	t.Helper()
	code, out, diag := labRun(t, home, append(args, "--json")...)
	var doc missingEvidence
	if code != cli.ExitIncomplete || diag != "" || json.Unmarshal([]byte(out), &doc) != nil ||
		doc.Schema != term.OperationSchema || doc.Operation != "wireless."+operation || doc.Status != "failed" ||
		doc.ResultVersion != 1 || doc.RequestID == "" || string(doc.Result) != "null" ||
		len(doc.Issues) != 1 || doc.Issues[0].Code != "insufficient_evidence" || doc.Issues[0].Field != field ||
		doc.Issues[0].Reason != reason || doc.Issues[0].Exit != code || doc.Evidence == nil || doc.Actions == nil {
		t.Fatalf("missing %q: exit %d, stdout %s stderr %s", reason, code, out, diag)
	}
	for _, action := range doc.Actions {
		if action.Effect != "read" || !strings.HasPrefix(action.Command, "wireless ") || !strings.Contains(action.Command, "--json") ||
			strings.Contains(action.Command, "--live") || strings.Contains(action.Command, "--collect ") || strings.Contains(action.Command, "--all") {
			t.Errorf("unsafe next action: %+v", action)
		}
	}
	return doc
}

func TestInspectBatchJSONChoices(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	at := time.Now().UTC().Add(-time.Hour)
	publishAP(t, home, "first", batchController("ac1", "198.51.100.1"), at, cache.SourceCollected, batchAPs)
	publishAP(t, home, "second", batchController("ac2", "198.51.100.2"), at.Add(time.Minute), cache.SourceCollected, batchAPs)
	args := []string{"inspect", "ap", "list", "--ap-id", "10", "--inventory-only", "--limit", "1", "--offset", "0", "--select", "id=ac1", "--select", "id=ac2", "--exclude", "id=ac3"}
	doc := evidenceFailure(t, home, "ap.list", "collection_id", "multiple_collections", args...)
	var page inspect.Page[inspect.CollectionChoice]
	if len(doc.Evidence) != 1 || json.Unmarshal(doc.Evidence[0], &page) != nil || page.Scope.Devices != 2 || len(page.Rows) != 2 ||
		len(doc.Actions) != 3 || !slices.Contains(page.Gaps, "incomplete_coverage") {
		t.Fatalf("candidate scope: %+v %+v", page, doc.Actions)
	}
	_, text, _ := labRun(t, home, args...)
	for i, row := range page.Rows {
		cmd := doc.Actions[i].Command
		for _, want := range []string{"--collection-id " + row.CollectionID, "--ap-id 10", "--inventory-only", "--limit 1", "--offset 0", "--environment lab", "--select id=ac1 --select id=ac2 --exclude id=ac3"} {
			if row.Recommended || !strings.Contains(cmd, want) || !strings.Contains(text, strings.Replace(cmd, " --json", "", 1)) {
				t.Fatalf("wrong replay %q for %+v, text %s", cmd, row, text)
			}
		}
		code, out, diag := labRun(t, home, strings.Fields(cmd)[1:]...)
		var reply struct {
			Result inspect.Page[inspect.AccessPoint]
		}
		if code != cli.ExitOK || json.Unmarshal([]byte(out), &reply) != nil || reply.Result.Scope.CollectionID != row.CollectionID ||
			reply.Result.Scope.APID != 10 || !reply.Result.Scope.InventoryOnly || reply.Result.Limit != 1 {
			t.Fatalf("could not replay %s: %d %s %s", cmd, code, out, diag)
		}
	}
}

func TestInspectComparisonJSONMissingBaseline(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	d := batchController("ac1", "198.51.100.1")
	at := time.Now().UTC().Add(-time.Hour)
	key := cache.DeviceKey(d, "")
	args := []string{"inspect", "risk", "compare", "--ac", "198.51.100.1", "--rule", "wireless.ap_not_running", "--select", "id=ac1"}
	publishAP(t, home, "one", d, at, cache.SourceCollected, batchAPs)
	root := (nboot.Env{App: "wireless", Home: home}).DataRoot()
	row := assess.Observation{DeviceKey: key, Rule: "wireless.ap_not_running", Subject: "ap:hall", Policy: string(evidence.DigestString("policy")), Status: "fail", Severity: "high", ObservationID: environment.ObservationID("one", key, 0), ObservedAt: at}
	for n := range 2 {
		if n > 0 {
			if err := environment.PublishOutcomes(t.Context(), root, "lab", "one", []assess.Observation{row}); err != nil {
				t.Fatal(err)
			}
		}
		doc := evidenceFailure(t, home, "risk.compare", "before", "assessment_pair_required", args...)
		var p inspect.Page[inspect.Assessment]
		if len(doc.Evidence) != 1 || json.Unmarshal(doc.Evidence[0], &p) != nil || p.Total != n || len(p.Rows) != n || p.Scope.DeviceKey != key || len(doc.Actions) != 1 ||
			!strings.Contains(doc.Actions[0].Command, "inspect assessment list --device-key "+key) || !strings.Contains(doc.Actions[0].Command, "--select id=ac1") {
			t.Fatalf("expected %d scoped assessments: %+v %+v", n, p, doc.Actions)
		}
		code, out, diag := labRun(t, home, strings.Fields(doc.Actions[0].Command)[1:]...)
		if code != cli.ExitOK || !json.Valid([]byte(out)) || strings.Contains(out, "ap:hall") || strings.Contains(out, "wireless.risk.compare") {
			t.Fatalf("discovery fabricated a pair: %d %s %s", code, out, diag)
		}
	}
}

func TestInspectJSONMissingDiscovery(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	key := cache.DeviceKey(batchController("ac1", "198.51.100.1"), "")
	for _, tc := range []struct{ name, field, next string }{
		{"ap.list", "collection_id", "inspect controller list"},
		{"risk.compare", "before", "inspect assessment list"},
	} {
		group, action, _ := strings.Cut(tc.name, ".")
		doc := evidenceFailure(t, home, tc.name, tc.field, "collection_unavailable",
			"inspect", group, action, "--device-key", key, "--exclude", "id=ac2", "--no-settings")
		if len(doc.Evidence) != 0 || len(doc.Actions) != 1 || !strings.Contains(doc.Actions[0].Command, tc.next+" --device-key "+key) ||
			!strings.Contains(doc.Actions[0].Command, "--environment lab --no-settings --exclude id=ac2") {
			t.Fatalf("unavailable discovery broadened scope: %+v", doc)
		}
	}
	code, out, diag := labRun(t, home, "inspect", "risk", "list", "--severity", "untrusted-input", "--json")
	if code != cli.ExitError || !json.Valid([]byte(out)) || strings.Contains(out+diag, "untrusted-input") || !strings.Contains(out, "invalid_arguments") {
		t.Fatalf("invalid filter leaked into a suggested command: %d %s %s", code, out, diag)
	}
}

func TestInspectJSONAmbiguousAP(t *testing.T) {
	t.Parallel()
	home := inspectFleet(t, floorAP, otherAP)
	doc := evidenceFailure(t, home, "radio.list", "ap_key", "ambiguous_ap",
		"inspect", "radio", "list", "--ap", "10", "--radio-id", "1", "--limit", "1")
	var page inspect.Page[inspect.ObjectRef]
	if len(doc.Evidence) != 1 || json.Unmarshal(doc.Evidence[0], &page) != nil || len(page.Rows) != 2 ||
		len(doc.Actions) != 3 || strings.Contains(string(doc.Evidence[0]), "192.0.2.") {
		t.Fatalf("unexpected target candidates: %+v %+v", page, doc.Actions)
	}
	for i, row := range page.Rows {
		cmd := doc.Actions[i].Command
		if !strings.Contains(cmd, "--collection-id fleet") || !strings.Contains(cmd, "--device-key "+row.DeviceKey) ||
			!strings.Contains(cmd, "--ap-key "+row.APKey) || !strings.Contains(cmd, "--radio-id 1 --limit 1") {
			t.Errorf("candidate no longer identifies the selected AP: %s", cmd)
		}
	}
}
