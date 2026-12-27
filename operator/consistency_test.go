package operator

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestReprojectionKeepsModelEvidenceGaps(t *testing.T) {
	for _, tc := range []struct {
		name, from, to, table, projection, gap string
		output                                 int
	}{
		{"duplicate station", "0600-5e10-0002", "0200-5e10-0001", "clients", "bindings", "ambiguous_identity", 2},
		{"row count", "clients: 2", "clients: 3", "clients", "bindings", "decode_warning", 2},
		{"duplicate radio", "Radio 2:", "Radio 1:", "aps", "aps", "ambiguous_identity", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := fullRequest(t)
			m := &req.Member
			o := &m.Capture.Outputs[tc.output]
			o.Raw = strings.Replace(o.Raw, tc.from, tc.to, 1)
			m.Receipt = ops.Receipt(m.Device, h3c.New(h3c.Options{}), wireless.Dimensions(), m.Capture, cache.SourceCollected, nil)
			replaytest.Publish(t, req)
			registry, err := operator.NewRegistry(OperationsForEnvironment(req.Ref.Environment, t.TempDir()))
			if err != nil {
				t.Fatal(err)
			}
			for op, table := range map[string]string{"wireless.model": tc.table, "wireless.reproject": tc.projection} {
				args := map[string]any{"collection_id": req.Ref.ID, "device_key": req.DeviceKey, "table": table}
				doc, err := registry.Call(t.Context(), op, args, nil)
				if err != nil {
					t.Fatal(err)
				}
				body, err := json.Marshal(doc["issues"])
				if err != nil || doc["status"] != "partial" || !strings.Contains(string(body), tc.gap) {
					t.Fatalf("%s: status=%v issues=%s err=%v", op, doc["status"], body, err)
				}
			}
		})
	}
}
