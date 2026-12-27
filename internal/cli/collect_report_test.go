package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
)

func TestCollectionSummaryCoverage(t *testing.T) {
	res := workflow.Collected{Summary: batch.Summary{Requested: 2}, Dimensions: map[string]map[evidence.Dimension]workflow.DimensionSummary{
		"ac1": {wireless.DimensionClients: {Status: evidence.StatusComplete, Facts: 8}, wireless.DimensionBlocked: {Status: evidence.StatusComplete}},
		"ac2": {wireless.DimensionClients: {Status: evidence.StatusPartial, Facts: 3}, wireless.DimensionBlocked: {Status: evidence.StatusComplete}},
	}}
	var out bytes.Buffer
	dims := []evidence.Dimension{wireless.DimensionClients, wireless.DimensionBlocked, wireless.DimensionConflicts}
	if err := writeCollectSummary(&out, res, dims, false); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"终端记录 11", "终端记录 1/2 台完整", "IP 冲突记录 未知", "黑名单 0"} {
		if !strings.Contains(out.String(), s) {
			t.Fatalf("missing %q: %s", s, out.String())
		}
	}
	out.Reset()
	if err := writeCollectSummary(&out, res, []evidence.Dimension{wireless.DimensionBlocked}, true); err != nil || out.Len() != 0 {
		t.Fatalf("quiet successful collection: output %q, error %v", &out, err)
	}
	if err := writeCollectSummary(&out, res, dims, true); err != nil || !strings.Contains(out.String(), "终端记录 1/2 台完整") {
		t.Fatalf("missing partial evidence in quiet mode: output %q, error %v", &out, err)
	}
}
