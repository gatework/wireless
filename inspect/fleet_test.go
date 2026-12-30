package inspect

import (
	"slices"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
)

func TestFleetRequiresEntireAuthorizedSweep(t *testing.T) {
	t.Parallel()
	table := stationTable(stationRow("0200-0000-0010", "192.0.2.10"))
	r := stationReader(t, table, table, table)
	in, err := health.New(assess.Policy{}, nil, health.Options{Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()})
	if err != nil {
		t.Fatal(err)
	}
	r.Inspector = in
	q := Query{CollectionID: "stations", Rule: string(health.RuleDuplicateMAC)}
	all, err := r.Risks(t.Context(), q)
	if err != nil || len(all.Rows) != 1 || len(all.Rows[0].EvidenceRefs) != 3 || len(all.Gaps) > 0 {
		t.Fatal(all, err)
	}
	r.Authorize = func(d device.Device) bool { return d.ID != "ac2" }
	partial, err := r.Risks(t.Context(), q)
	if err != nil || partial.Total != 0 || partial.Scope.Devices != 2 || len(partial.Observations) != 2 || !slices.Contains(partial.Gaps, "fleet_scope_required") {
		t.Fatal(partial, err)
	}
}

func TestControllerDiscoveryBeforeFirstCapture(t *testing.T) {
	t.Parallel()
	r := Reader{Path: t.TempDir() + "/empty.db", Environment: "lab", Devices: []device.Device{{ID: "ac1"}}}
	p, err := r.Controllers(t.Context(), Query{})
	if err != nil || p.Total != 1 || len(p.Rows) != 1 || !slices.Contains(p.Gaps, "observation_unavailable") {
		t.Fatal(p, err)
	}
}

func TestFleetDuplicateMACRequiresVerifiedTunnelEvidence(t *testing.T) {
	t.Parallel()
	in, err := health.New(assess.Policy{}, nil, health.Options{Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		reused bool
		want   int
	}{{"paired", false, 1}, {"reused AP", true, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b := tunnelSample(t, "Master"), tunnelSample(t, "Backup")
			b.reused = tc.reused
			r := stationSamples(t, 0, a, b)
			r.Inspector = in
			p, err := r.Risks(t.Context(), Query{CollectionID: "stations", Rule: string(health.RuleDuplicateMAC)})
			if err != nil || p.Total != tc.want || len(p.Gaps) != 0 {
				t.Fatal("client on unrelated AP must still be reported", p, err)
			}
		})
	}
}
