package inspect

import (
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestPartialConfigurationReplay(t *testing.T) {
	t.Parallel()
	const raw = "#\nwlan ap AP1 model M\n radio 1\n#\nwlan service-template lab\n ssid Lab\n service-template enable\n#\n"
	for _, tc := range []struct {
		name, tail string
		code       failure.Code
		want       int
	}{
		{"recovered", "return", failure.CodeIncomplete, 1},
		{"truncated", "", failure.CodeIncomplete, 0},
		{"timeout", "return", failure.CodeTimeout, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root, ctx := t.TempDir(), t.Context()
			at := time.Now().UTC().Add(-time.Minute)
			d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
			c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: h3c.CommandConfiguration, Raw: raw + tc.tail, RecordedAt: at}}}
			receipt := ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{configDim}, c, cache.SourceCollected, nil)
			receipt.Dimensions[0].Status = evidence.StatusPartial
			receipt.Failure = tc.code
			b := environment.Collection{Module: "wireless", ID: "config", Started: at, Finished: at, Devices: []environment.Member{{Device: d, Capture: c, Receipt: receipt}}}
			if err := environment.Publish(ctx, root, "lab", b); err != nil {
				t.Fatal(err)
			}
			r := Reader{Path: filepath.Join(root, "lab.sqlite"), Environment: "lab", Devices: []device.Device{d}}
			q := Query{CollectionID: b.ID, DeviceKey: receipt.DeviceKey()}
			p, err := r.ConfiguredAPs(ctx, q)
			if err != nil || len(p.Rows) != tc.want || len(p.Observations) != 1 || p.Observations[0].Status != evidence.StatusPartial || !slices.Contains(p.Gaps, "incomplete_configuration") {
				t.Fatal(p, err)
			}
			services, err := r.Services(ctx, q)
			if err != nil || len(services.Rows) != tc.want {
				t.Fatal(services, err)
			}
			if tc.want == 1 && !slices.Equal(services.Rows[0].EvidenceRefs, []string{environment.ObservationID(b.ID, q.DeviceKey, 0)}) {
				t.Fatal("lost source")
			}
			deployments, err := r.CheckAPs(ctx, q)
			if err != nil || len(deployments.Rows) != 0 {
				t.Fatal("partial receipt used as runtime evidence", err)
			}
		})
	}
}
