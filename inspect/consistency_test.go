package inspect

import (
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
)

func TestSessionVerdictBeforePaging(t *testing.T) {
	t.Parallel()
	s := sessionFixture(t, "clients")
	a := sessionFixture(t, "dot1x")
	r := sessionReader(t, s, strings.ReplaceAll(a, "AP-1F-01", "AP-other"), 0)
	for _, offset := range []int{0, 1, 2} {
		p, err := r.Sessions(t.Context(), Query{CollectionID: "auth", Limit: 1, Offset: offset})
		if err != nil || p.Total != 2 || !slices.Contains(p.Gaps, "association_conflict") {
			t.Fatalf("page at %d lost conflict, total %d gaps %v error %v", offset, p.Total, p.Gaps, err)
		}
	}
	p, err := r.Sessions(t.Context(), Query{CollectionID: "auth", Target: "0200-5e10-0009"})
	if err != nil || p.Total != 1 || slices.Contains(p.Gaps, "association_conflict") {
		t.Fatal(p, err)
	}
}

func TestReportedWidth(t *testing.T) {
	t.Parallel()
	for width, want := range map[string]int{"20": 20, "40 MHz": 40, "80MHz": 80, "160mhz": 160, "320": 320, "20/40/80MHz": 0, "-1": 0, "999MHz": 0} {
		got := radioRow(&sweep{}, "ap1", true, wireless.Radio{Bandwidth: width}).Bandwidth
		if got == nil && want != 0 || got != nil && *got != want {
			t.Errorf("wrong width %q, want %d", width, want)
		}
	}
}

func TestAdmissionGapRetainsFailedBSSStatus(t *testing.T) {
	t.Parallel()
	s := &sweep{snapshot: &wireless.Snapshot{}, refs: map[evidence.Dimension]ObservationRef{
		clients:               {ID: "station", Status: evidence.StatusComplete},
		wireless.DimensionBSS: {Status: evidence.StatusPartial},
	}}
	s.snapshot.BSS.Facts = []wireless.BSS{{}}
	s.discardIncomplete()
	if got := s.snapshot.BSS; got.Status != evidence.StatusPartial || len(got.Facts) != 0 {
		t.Fatal(got)
	}
	v := &wireless.ClientView{AdmissionGap: wireless.DimensionBSS}
	f := diagnose.Finding{Code: diagnose.CodeEvidencePartial, Dimension: wireless.DimensionBSS}
	got := s.symptom(v, &diagnose.Report{}, f)
	if got.SuggestedOperation != "wireless.bss.list" || !slices.Equal(got.MissingEvidence, []string{"admission_unverified_bss"}) ||
		!slices.Equal(got.EvidenceRefs, []string{"station"}) || got.PossibleCause != "" {
		t.Fatal(got)
	}
}
