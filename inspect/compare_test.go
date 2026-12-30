package inspect

import (
	"reflect"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func TestComparisonRequiresEveryMemberAndSupplement(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	batch := func(at time.Time) evaluation {
		return evaluation{keys: []string{"a", "b"}, samples: map[string]map[evidence.Dimension]time.Time{
			"a": {clients: at, wireless.DimensionConflicts: at},
			"b": {clients: now},
		}}
	}
	a, b := batch(now), batch(now.Add(time.Minute))
	obj := ObjectRef{DeviceKey: "a"}
	rules, err := catalog()
	if err != nil {
		t.Fatal(err)
	}
	if got := discontinuity(a, b, obj, rules[health.RuleDuplicateMAC]); got != "not_newer" {
		t.Fatal(got)
	}
	b.samples["b"][clients] = now.Add(time.Minute)
	if got := discontinuity(a, b, obj, rules[health.RuleDuplicateMAC]); got != "" {
		t.Fatal(got)
	}
	b.samples["a"][wireless.DimensionConfiguration] = now
	if got := discontinuity(a, b, obj, rules[health.RuleRecentConflicts]); got != "evidence_changed" {
		t.Fatal(got)
	}
	a.samples["a"][wireless.DimensionConfiguration] = now
	if got := discontinuity(a, b, obj, rules[health.RuleRecentConflicts]); got != "not_newer" {
		t.Fatal(got)
	}
}

func TestCompareRejectsUncorroboratedFleetClaim(t *testing.T) {
	mac, err := wireless.ParseMAC("0200-0000-0001")
	if err != nil {
		t.Fatal(err)
	}
	row := assess.Observation{Rule: string(health.RuleDuplicateMAC), DeviceKey: "a", Subject: "client:" + mac.H3C(), Status: "fail", ObservationID: "aa"}
	e := evaluation{rows: []assess.Observation{row}}
	e.verifyClaims(map[wireless.MAC]int{mac: 2})
	if !reflect.DeepEqual(e.rows[0], row) {
		t.Fatal(e.rows)
	}
	e.verifyClaims(map[wireless.MAC]int{mac: 1})
	if e.rows[0].ObservationID != "" || e.rows[0].Status != "incomplete" {
		t.Fatal(e.rows)
	}
}

func TestAPComparisonRequiresUniqueHardware(t *testing.T) {
	base := wireless.AccessPoint{Name: "east", Model: "T1", Serial: "SN01", MAC: wireless.MAC{2, 0, 0, 0, 0, 1}}
	id := func(ap wireless.AccessPoint, others ...wireless.AccessPoint) hardware {
		t.Helper()
		e := evaluation{hardware: map[string]hardware{}}
		e.recordHardware("first", append(others, ap))
		e.recordHardware("second", []wireless.AccessPoint{base})
		return e.hardware[APKey("first", ap.Name)]
	}
	serialOnly := wireless.AccessPoint{Name: base.Name, Serial: base.Serial}
	for _, tc := range []struct {
		name string
		x, y hardware
		want string
	}{
		{"serial to MAC", id(serialOnly), id(base), ""},
		{"placeholder", id(wireless.AccessPoint{Name: "east", Serial: "N/A"}), id(serialOnly), "hardware_unverified"},
		{"repeated serial", id(base, wireless.AccessPoint{Name: "west", Serial: base.Serial}), id(base), "hardware_unverified"},
		{"repeated MAC", id(base), id(base, wireless.AccessPoint{Name: "west", MAC: base.MAC}), "hardware_unverified"},
		{"MAC previously assigned elsewhere", id(serialOnly, wireless.AccessPoint{Name: "west", MAC: base.MAC}), id(base), "hardware_unverified"},
		{"serial reassigned elsewhere", id(base), id(wireless.AccessPoint{Name: "east", MAC: base.MAC}, wireless.AccessPoint{Name: "west", Serial: base.Serial}), "hardware_unverified"},
		{"group MAC", id(base), id(wireless.AccessPoint{Name: "east", Serial: base.Serial, MAC: wireless.MAC{1}}), "hardware_unverified"},
		{"different model", id(base), id(wireless.AccessPoint{Name: "east", Serial: base.Serial, Model: "T2"}), "hardware_changed"},
		{"changed MAC", id(base), id(wireless.AccessPoint{Name: "east", Serial: base.Serial, MAC: wireless.MAC{2, 0, 0, 0, 0, 2}}), "hardware_changed"},
		{"changed serial", id(base), id(wireless.AccessPoint{Name: "east", Serial: "SN02", MAC: base.MAC}), "hardware_changed"},
	} {
		forward, reverse := tc.x.discontinuity(tc.y), tc.y.discontinuity(tc.x)
		if forward != tc.want || reverse != tc.want {
			t.Errorf("%s: got forward=%q, reverse=%q, want %q", tc.name, forward, reverse, tc.want)
		}
	}
}
