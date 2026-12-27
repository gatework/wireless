package operator

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestStationDiagnosisExcludesUncorroboratedTables(t *testing.T) {
	t.Parallel()
	for _, tc := range []string{"duplicate", "reused", "unreported", "stale", "digest"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			req := radioRequest(t)
			m := &req.Member
			profile, ok := controller.Lookup(m.Device.Platform)
			if !ok {
				t.Fatal("unknown profile")
			}
			at := m.Capture.Outputs[2].RecordedAt
			c := verifiedCapture(m, profile, req.Ref.ID, at)
			if len(c.Outputs) != 4 {
				t.Fatal("verified tables dropped")
			}
			for i := range m.Receipt.Dimensions {
				d := &m.Receipt.Dimensions[i]
				if d.Dimension != wireless.DimensionDot1X {
					continue
				}
				switch tc {
				case "duplicate":
					m.Capture.Outputs = append(m.Capture.Outputs, m.Capture.Outputs[0])
				case "reused":
					d.Source, d.Commands[0].Source = cache.SourceReused, cache.SourceReused
				case "unreported":
					d.Status = evidence.StatusNotRequested
				case "stale":
					old := at.Add(-time.Hour)
					d.ObservedAt, d.Commands[0].ObservedAt, m.Capture.Outputs[0].RecordedAt = old, old, old
				case "digest":
					m.Capture.Outputs[0].Raw += "changed"
				}
			}
			c = verifiedCapture(m, profile, req.Ref.ID, at)
			if _, ok := c.Output(h3c.CommandDot1X); ok || len(c.Outputs) != 3 {
				t.Fatal("unverified table retained or unrelated evidence lost")
			}
		})
	}
}
