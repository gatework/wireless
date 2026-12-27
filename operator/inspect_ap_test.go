package operator

import (
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/vendors/h3c"
)

// AP #1 has readings. AP #2 has an unmeasured live radio and a down radio.
func TestAPScopedRiskEvidence(t *testing.T) {
	req, root := lab(t)
	m := req.Member
	in := &m.Capture.Outputs[1]
	in.Raw = strings.NewReplacer("number of connected APs: 1", "number of connected APs: 2", "State                         : Idle", "State                         : Run", "<AC-1>", "Radio 1:\n    State : Up\n    Channel : 6\nRadio 2:\n    State : Down\n    Channel : 36\n<AC-1>").Replace(in.Raw)
	m.Receipt = ops.Receipt(m.Device, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionClients, wireless.DimensionAccessPoints, wireless.DimensionDot1X, wireless.DimensionMAC}, m.Capture, cache.SourceCollected, nil)
	id := "radio-filter"
	if err := environment.Publish(t.Context(), root, "lab", environment.Collection{Module: "wireless", ID: id, Started: m.Capture.Outputs[0].RecordedAt, Finished: m.Capture.Outputs[3].RecordedAt, Devices: []environment.Member{m}}); err != nil {
		t.Fatal(err)
	}
	reg, err := op.NewRegistry(AssistantOperations())
	if err != nil {
		t.Fatal(err)
	}
	ap := APKey(req.DeviceKey, "AP-2F-01")
	args := map[string]any{"collection_id": id, "environment": "lab", "ap_key": ap}
	radio := callRead(t.Context(), t, reg, "radio.list", args)["result"].(inspect.Page[inspect.Radio])
	if len(radio.Rows) != 2 || radio.Rows[0].Up == nil || !*radio.Rows[0].Up || radio.Rows[0].Usage != nil || radio.Rows[1].Up == nil || *radio.Rows[1].Up {
		t.Fatal("unexpected radio fixture", len(radio.Rows), radio.Gaps)
	}
	t.Logf("radio.list verified up=true usage=nil and up=false for B, gaps=%v", radio.Gaps)
	for _, rule := range []string{"wireless.radio_busy", "wireless.radio_down"} {
		args["rule"] = rule
		delete(args, "ap_key")
		all := callRead(t.Context(), t, reg, "risk.list", args)["result"].(inspect.Page[inspect.Finding])
		args["ap_key"] = ap
		doc := callRead(t.Context(), t, reg, "risk.list", args)
		p := doc["result"].(inspect.Page[inspect.Finding])
		if all.Total != 1 {
			t.Fatal(all)
		}
		if rule == "wireless.radio_busy" {
			if p.Total != 0 || doc["status"] != "partial" || !slices.Contains(p.Gaps, "not_assessed_"+rule) {
				t.Fatal(doc)
			}
		} else if p.Total != 1 || p.Rows[0].Object.APKey != ap || p.Rows[0].Object.RadioID != 2 || p.Rows[0].Measurement == nil || p.Rows[0].Measurement.Value != 1 || len(p.Gaps) != 0 {
			t.Fatal(doc)
		}
	}
	args["ap_key"] = "absent"
	page := callRead(t.Context(), t, reg, "risk.list", args)["result"].(inspect.Page[inspect.Finding])
	if page.Total != 0 || !slices.Contains(page.Gaps, "ap_unobserved") {
		t.Fatal(page)
	}
}
