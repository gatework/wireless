package cli_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestHealthReportsMixedRadioCoverage(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "wireless.yml")
	if err := os.WriteFile(settings, []byte("policy: policy.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policy.yml"), []byte("only_enabled: true\nrules:\n  wireless.radio_busy: {enabled: true}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, first, second string
		partial             bool
	}{
		{"measured_busy", "82", "40", false},
		{"unmeasured", "N/A", "40", true},
		{"mixed", "82", "N/A", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := labHome(t, ac1)
			src := snapshotRoot(t)
			st, err := snapshot.Open(src)
			if err != nil {
				t.Fatal(err)
			}
			c, ok, err := st.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
			if err != nil || !ok {
				t.Fatal(err)
			}
			for i, o := range c.Outputs {
				if o.Command != h3c.CommandAccessPoints {
					continue
				}
				c.Outputs[i].Raw = strings.NewReplacer("Channel usage(%)          : 82", "Channel usage(%)          : "+tc.first, "Channel usage(%)          : 40", "Channel usage(%)          : "+tc.second).Replace(o.Raw)
			}
			if err := st.Save(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			id := importRuntime(t, home, src)
			code, body, diag := labRun(t, home, "health", "--settings", settings, "--snapshot", id, "--json")
			var doc struct {
				Status string
				Result health.Report
			}
			if err := json.Unmarshal([]byte(body), &doc); err != nil || len(doc.Result.Controllers) != 1 {
				t.Fatalf("fixture failed exit=%d err=%v diag=%s", code, err, diag)
			}
			ac := doc.Result.Controllers[0]
			for _, r := range ac.Assessment.Rules {
				if r.Rule != health.RuleRadioBusy {
					continue
				}
				wantCode, wantStatus := cli.ExitOK, "ok"
				if tc.partial {
					wantCode, wantStatus = cli.ExitIncomplete, "partial"
				}
				if code != wantCode || doc.Status != wantStatus || (len(r.Missing) > 0) != tc.partial || (r.Findings == 1) != (tc.first == "82") {
					t.Fatalf("exit=%d status=%s rule=%+v", code, doc.Status, r)
				}
				human, _, _ := labRun(t, home, "health", "--settings", settings, "--snapshot", id)
				if human != wantCode {
					t.Errorf("human exit=%d want %d", human, wantCode)
				}
				if tc.name == "mixed" {
					got, _, _ := labRun(t, home, "health", "--settings", settings, "--snapshot", id, "--fail-on", "medium", "--json")
					if got != cli.ExitFindings {
						t.Errorf("explicit threshold lost priority: %d", got)
					}
				}
				return
			}
			t.Fatal("missing radio_busy rule")
		})
	}
}

func TestHealthThresholdWithPartialReceipt(t *testing.T) {
	t.Parallel()
	home, src := labHome(t, ac1), snapshotRoot(t)
	st, err := snapshot.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	c, ok, err := st.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
	if err != nil || !ok {
		t.Fatal(err)
	}
	for i, o := range c.Outputs {
		if o.Command == h3c.CommandClients {
			c.Outputs[i].Raw = "unrecognized client table"
		}
	}
	if err := st.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	id := importRuntime(t, home, src)
	args := []string{"health", "--snapshot", id, "--focus", "security", "--severity", "low"}
	for _, tc := range []struct {
		threshold string
		exit      int
		status    string
	}{
		{"critical", cli.ExitIncomplete, "partial"},
		{"high", cli.ExitFindings, "findings"},
	} {
		code, body, diag := labRun(t, home, append(args, "--fail-on", tc.threshold, "--json")...)
		var doc struct {
			Status string
			Result health.Report
		}
		if err := json.Unmarshal([]byte(body), &doc); err != nil || code != tc.exit || doc.Status != tc.status || !strings.Contains(body, string(health.RuleAPNotRunning)) {
			t.Fatalf("threshold=%s exit=%d status=%q err=%v diag=%s", tc.threshold, code, doc.Status, err, diag)
		}
	}
}
