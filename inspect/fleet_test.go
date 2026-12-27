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
