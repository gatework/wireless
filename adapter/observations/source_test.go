package observations_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestSourceRejectsIdentityMismatchAtEveryLevel(t *testing.T) {
	t.Parallel()
	const table = wireless.DimensionClients
	d := device.Device{ID: "one", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	sample := capture.Output{Command: h3c.CommandClients, Raw: "Total number of clients: 0\n", RecordedAt: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{sample}}
	receipt := ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{table}, c, cache.SourceCollected, nil)
	m := environment.Member{Device: d, Capture: c, Receipt: receipt}
	if got := observations.Source(&m, "collection", table); got != environment.ObservationID("collection", receipt.DeviceKey(), 0) {
		t.Fatalf("clean witness missing: %q", got)
	}
	dim := &m.Receipt.Dimensions[0]
	for i, field := range []*cache.IdentityStatus{&m.Receipt.Identity, &dim.Identity, &dim.Commands[0].Identity, &m.Capture.Outputs[0].Identity} {
		before := *field
		*field = cache.IdentityMismatch
		if got := observations.Source(&m, "collection", table); got != "" {
			t.Errorf("identity layer %d: %s", i, got)
		}
		*field = before
	}
}

func TestDecodedSourceRequiresExactWitness(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	for _, name := range []string{"exact", "duplicate", "command", "digest", "output", "time", "mismatch", "foreign_device", "foreign_run", "partial", "reused"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := member(d, epoch, wireless.DimensionClients)
			cmd := m.Receipt.Dimensions[0].Commands[0]
			tab := evidence.Observation[wireless.Client]{Dimension: wireless.DimensionClients, Status: evidence.StatusComplete,
				ObservedAt: epoch, Sources: []evidence.SourceRef{{Command: cmd.Command, Digest: cmd.Digest}}}
			var want string
			switch name {
			case "exact":
				want = environment.ObservationID("one", m.Receipt.DeviceKey(), 0)
			case "duplicate":
				m.Capture.Outputs = append(m.Capture.Outputs, m.Capture.Outputs[0])
			case "command":
				tab.Sources[0].Command = h3c.CommandDot1X
			case "digest":
				tab.Sources[0].Digest = evidence.DigestString("different")
			case "output":
				m.Capture.Outputs[0].Raw = "different"
			case "time":
				tab.ObservedAt = epoch.Add(time.Second)
			case "mismatch":
				m.Capture.Outputs[0].Identity = cache.IdentityMismatch
			case "foreign_device":
				m.Capture.Host = netip.MustParseAddr("192.0.2.2")
			case "foreign_run":
				m.Capture.Outputs[0].CollectionID = "other"
			case "partial":
				tab.Status = evidence.StatusPartial
			case "reused":
				m.Receipt.Dimensions[0].Source = cache.SourceReused
			}
			if got := observations.DecodedSource(&m, "one", tab); got != want {
				t.Fatalf("witness=%q, want %q", got, want)
			}
		})
	}
}

func TestSkippedMeasurementWitnessCannotBecomeEvidence(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}
	const table = wireless.DimensionClients
	m := member(d, epoch, table)
	const id = "poll"
	want := environment.ObservationID(id, m.Receipt.DeviceKey(), 0)
	if observations.PartialSource(&m, id, table) != "" {
		t.Fatal("complete row was classified as an incomplete observation")
	}
	dim := &m.Receipt.Dimensions[0]
	dim.Status = evidence.StatusPartial
	if observations.Source(&m, id, table) != "" || observations.PartialSource(&m, id, table) != want {
		t.Fatal("partial command must remain traceable without proving recovery")
	}
	dim.Commands[0].Identity = cache.IdentityMismatch
	if observations.PartialSource(&m, id, table) != "" {
		t.Fatal("foreign command was used as a witness")
	}
	dim.Commands[0].Identity = m.Capture.Outputs[0].Identity
	m.Capture.Outputs[0].Raw = "altered"
	if observations.PartialSource(&m, id, table) != "" {
		t.Fatal("altered command was used as a witness")
	}
}
