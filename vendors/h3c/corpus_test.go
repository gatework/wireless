package h3c_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/vendors/h3c"
)

// TestPrivateCorpus decodes external snapshots one controller at a time.
// Even errors must not print addresses, paths, labels or command text.
func TestPrivateCorpus(t *testing.T) {
	root := os.Getenv("WIRELESS_CORPUS")
	if root == "" {
		t.Skip("WIRELESS_CORPUS not set")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal("cannot read private corpus")
	}
	v := h3c.New(h3c.Options{})
	var controllers, unreadable, missingPolicy, diagnosed, inspected int
	type totals struct {
		facts, incomplete, issues, drift int
	}
	counts := map[evidence.Dimension]totals{}
	for _, e := range entries {
		if _, err := netip.ParseAddr(e.Name()); err != nil || !e.IsDir() {
			continue
		}
		controllers++
		c, err := snapshot.ReadDir(t.Context(), filepath.Join(root, e.Name()))
		if err != nil {
			unreadable++
			continue
		}
		s, err := v.DecodeContext(t.Context(), c)
		if err != nil {
			unreadable++
			continue
		}
		for _, dim := range wireless.Dimensions() {
			sum := counts[dim]
			status, n, issues := s.Observed(dim)
			sum.facts += n
			if !status.Complete() {
				sum.incomplete++
			}
			for _, issue := range issues {
				if issue.Code == "count_drift" {
					sum.drift++
				} else {
					sum.issues++
				}
			}
			counts[dim] = sum
		}
		if cfg, ok := s.Config(); !ok || len(cfg.Groups) == 0 {
			missingPolicy++
		}
		diagnosed += verifyAnalysis(t, v, s)
		inspected++
	}
	t.Logf("controllers %d unreadable %d missing policy %d", controllers, unreadable, missingPolicy)
	t.Logf("inspected %d diagnosed %d", inspected, diagnosed)
	if controllers == 0 || unreadable != 0 || missingPolicy != 0 || inspected != controllers || diagnosed != counts[wireless.DimensionClients].facts {
		t.Fail()
	}
	for _, dim := range wireless.Dimensions() {
		sum := counts[dim]
		t.Logf("%s facts %d incomplete %d issues %d count drift %d", dim, sum.facts, sum.incomplete, sum.issues, sum.drift)
		if sum.incomplete != 0 || sum.issues != 0 {
			t.Fail()
		}
	}
}

// Check the operational consumers without logging any individual findings
// or retaining other controllers' captures. A finding isn't a test failure.
func verifyAnalysis(t *testing.T, vendor *h3c.Vendor, s *wireless.Snapshot) int {
	t.Helper()
	opts := diagnose.DefaultOptions()
	diag, err := diagnose.New(opts)
	if err != nil {
		t.Fatal("invalid diagnosis defaults")
	}
	in, err := health.New(assess.Policy{}, vendor, health.Options{Quality: opts.Quality, Roaming: opts.Roaming})
	if err != nil {
		t.Fatal("invalid inspection defaults")
	}
	ix := wireless.NewIndex(s)
	report, err := in.Run(t.Context(), ix, nil)
	if err != nil || len(report.Controllers) != 1 || report.Controllers[0].Controller.Host != s.Controller.Host {
		t.Fatal("controller inspection failed")
	}
	var n int
	for client := range ix.Clients() {
		r := diag.Client(ix, &client, nil)
		if r.MAC != client.Client.MAC || r.Controller.Host != s.Controller.Host || r.Quality.Total < 0 || r.Quality.Total > 100 {
			t.Fatal("inconsistent station diagnosis")
		}
		n++
	}
	return n
}
