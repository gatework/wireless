package operator

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

// Start with synthetic AP and client output. Decode, evaluate and save the decisions using the real inspector.
// Do not handcraft pass/fail rows. Confirm the public registry's view of the two saved assessments.
func TestComparisonRequiresContinuousEvidence(t *testing.T) {
	for _, mode := range []string{"newer", "unknown_hardware", "changed_serial", "reversed_ap_time", "conflicting_measurements"} {
		t.Run(mode, func(t *testing.T) {
			req, root := lab(t)
			v := h3c.New(h3c.Options{})
			in, err := health.New(assess.Policy{}, nil, health.Options{Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()})
			if err != nil {
				t.Fatal(err)
			}
			rule := health.RuleRadioBusy
			if mode == "reversed_ap_time" {
				rule = health.RulePoorQualityShare
			}
			reg, err := op.NewRegistry(AssistantOperations())
			if err != nil {
				t.Fatal(err)
			}
			at := time.Now().UTC().Truncate(time.Second).Add(-65 * time.Minute)
			for i, id := range []string{"earlier", "later"} {
				m := radioRequest(t).Member
				ap := &m.Capture.Outputs[1]
				clients := &m.Capture.Outputs[2]
				first := at.Add(time.Duration(i) * time.Hour)
				for j := range m.Capture.Outputs {
					m.Capture.Outputs[j].RecordedAt = first.Add(time.Duration(j) * time.Second)
				}
				const witness = 1
				if i == 1 && mode != "conflicting_measurements" {
					ap.Raw = strings.Replace(ap.Raw, "usage(%)          : 82", "usage(%)          : 22", 1)
				}
				switch mode {
				case "unknown_hardware":
					ap.Raw = strings.NewReplacer("Serial ID                     : SN0001\n", "", "MAC address                   : 0200-5e20-0010\n", "").Replace(ap.Raw)
					if i == 1 {
						ap.Raw = strings.Replace(ap.Raw, "0200-5e20-0011", "0200-5e20-0099", 1)
					}
				case "changed_serial":
					if i == 1 {
						ap.Raw = strings.Replace(ap.Raw, "SN0001", "REPLACEMENT", 1)
					}
				case "conflicting_measurements":
					if i == 1 {
						ap.Raw = strings.Replace(ap.Raw, "usage(%)          : 82", "usage(%)          : 82\n    Channel usage(%)          : 0", 1)
					}
				case "reversed_ap_time":
					// Same five stations, same good RSSI. Only the utilization changes.
					first = at.Add(time.Duration(i) * time.Minute)
					m.Capture.Outputs[0].RecordedAt = first
					clients.RecordedAt = first
					ap.RecordedAt = at.Add([]time.Duration{29 * time.Minute, 2 * time.Minute}[i])
					m.Capture.Outputs[3].RecordedAt = ap.RecordedAt
					_, template, ok := strings.Cut(clients.Raw, "Total number of clients: 2")
					if !ok {
						t.Fatal("invalid template")
					}
					template, _, _ = strings.Cut(template, "--------------------------------------------------------------------------------")
					clients.Raw = "display wlan client verbose\nTotal number of clients: 5\n"
					for n := 1; n <= 5; n++ {
						clients.Raw += strings.NewReplacer("0200-5e10-0001", fmt.Sprintf("0200-0000-%04x", n), "192.0.2.10", fmt.Sprintf("192.0.2.%d", n)).Replace(template) + "--------------------------------------------------------------------------------\n"
					}
					clients.Raw += "<AC-1>\n"
					if i == 0 {
						ap.Raw = strings.Replace(ap.Raw, "usage(%)          : 82", "usage(%)          : 99", 1)
					}
				}
				if mode == "reversed_ap_time" {
					m.Capture.Outputs[1], m.Capture.Outputs[2] = m.Capture.Outputs[2], m.Capture.Outputs[1]

				}
				m.Receipt = ops.Receipt(m.Device, v, []evidence.Dimension{wireless.DimensionClients, wireless.DimensionAccessPoints, wireless.DimensionDot1X, wireless.DimensionMAC}, m.Capture, cache.SourceCollected, nil)
				batch := environment.Collection{Module: "wireless", ID: id, Started: first, Finished: m.Capture.Outputs[3].RecordedAt, Devices: []environment.Member{m}}
				if err := environment.Publish(t.Context(), root, "lab", batch); err != nil {
					t.Fatal(err)
				}
				snap, err := v.DecodeContext(t.Context(), m.Capture)
				if err != nil {
					t.Fatal(err)
				}
				rr, err := in.RunCollected(t.Context(), wireless.NewIndex(snap))
				if err != nil {
					t.Fatal(err)
				}
				rows := in.Outcomes(rr.Controllers[0], assess.Observation{DeviceKey: req.DeviceKey, Rule: string(rule), Status: "pass", Severity: "medium", ObservedAt: m.Capture.Outputs[witness].RecordedAt, ObservationID: environment.ObservationID(id, req.DeviceKey, witness)})
				if len(rows) == 0 {
					t.Fatal("no decisions")
				}
				if err := environment.PublishOutcomes(t.Context(), root, "lab", id, rows); err != nil {
					t.Fatal(err)
				}
				if mode == "reversed_ap_time" && i == 0 {
					doc := callRead(t.Context(), t, reg, "risk.list", map[string]any{"environment": "lab", "collection_id": id, "rule": string(rule)})
					findings := doc["result"].(inspect.Page[inspect.Finding])
					if len(findings.Rows) != 1 {
						t.Fatal(findings)
					}
					m := findings.Rows[0].Measurement
					if m == nil || m.Numerator == nil || *m.Numerator != 5 || m.Denominator == nil || *m.Denominator != 5 || m.Value != 100 || m.Threshold != 30 {
						t.Fatalf("missing measured quality share: %+v", m)
					}
				}
			}
			doc := callRead(t.Context(), t, reg, "risk.compare", map[string]any{"environment": "lab", "before": "earlier", "after": "later", "rule": string(rule)})
			p := doc["result"].(inspect.Page[inspect.Transition])
			want := "incomparable"
			if mode == "newer" {
				want = "resolved"
			}
			patrolled, err := reg.Call(t.Context(), "wireless.patrol", map[string]any{"environment": "lab", "before": "earlier", "after": "later"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			page := patrolled["result"].(patrol.Page)
			if page.Reports[0].Source != "wireless_assessment" || (mode == "newer") != slices.ContainsFunc(page.Items, func(i patrol.Item) bool { return i.Rule == string(rule) && i.Change == "resolved" }) {
				t.Fatalf("bad transition %s: %+v", mode, page)
			}
			if p.Total == 0 || mode != "conflicting_measurements" && p.Total != 1 {
				t.Fatal(p)
			}
			for _, row := range p.Rows {
				if row.State != want || want == "incomparable" && row.Reason == "" {
					t.Errorf("unexpected transition: %+v", row)
				}
			}
		})
	}
}
