package operator

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/wireless"
)

type modelDoc struct {
	Status string
	Result struct {
		Rows  []wirelessRow
		Total int
	}
	Next []struct {
		Operation string
		Arguments map[string]any
	} `json:"next_actions"`
}

func TestModelScopedDrillDown(t *testing.T) {
	req := radioRequest(t)
	replaytest.Publish(t, req)
	for _, bound := range []bool{true, false} {
		items := AssistantOperations()
		base := map[string]any{"environment": "lab", "collection_id": req.Ref.ID, "device_key": req.DeviceKey}
		if bound {
			items = OperationsForEnvironment("lab", t.TempDir())
			delete(base, "environment")
		}
		registry, err := op.NewRegistry(items)
		if err != nil {
			t.Fatal(err)
		}
		read := func(fields map[string]any) modelDoc {
			t.Helper()
			args := maps.Clone(base)
			maps.Copy(args, fields)
			before := maps.Clone(args)
			result, err := registry.Call(t.Context(), "wireless.model", args, nil)
			if err != nil || !maps.Equal(before, args) {
				t.Fatalf("%v: %v", args, err)
			}
			data, err := json.Marshal(result)
			var doc modelDoc
			if err != nil || json.Unmarshal(data, &doc) != nil || doc.Status != "ok" || strings.Contains(string(data), "AP-1F-01") {
				t.Fatalf("%v: %s %v", args, data, err)
			}
			return doc
		}
		ac := read(map[string]any{"table": "controller"}).Result.Rows[0]
		if a := ac.Controller; a == nil || a.RunningAPs != 1 || a.IdleAPs != 1 || a.RadiosUp != 2 || a.MeasuredRadios != 2 || *a.MaxUsage != 82 || *a.Remaining != 3 || *ac.APCount != 2 {
			t.Fatalf("overview %+v", a)
		}
		weak := read(map[string]any{"rssi_below": 20}).Result
		if weak.Total != 1 || weak.Rows[0].RSSI != 12 {
			t.Fatal(weak)
		}
		client := read(map[string]any{"mac": "0200-5e10-0001", "ip": "::ffff:192.0.2.10", "radio_id": 1}).Result
		if client.Total != 1 || client.Rows[0].APKey == "" {
			t.Fatal(client)
		}
		key := client.Rows[0].APKey
		for _, table := range []string{"aps", "dot1x_sessions"} {
			if got := read(map[string]any{"table": table, "ap_key": key}); got.Result.Total != 1 || got.Result.Rows[0].APKey != key {
				t.Fatal(table, got)
			}
		}
		if got := read(map[string]any{"table": "aps", "ap_state": "Idle"}); got.Result.Total != 1 || got.Result.Rows[0].APState != "Idle" {
			t.Fatal(got)
		}
		if got := read(map[string]any{"table": "clients", "ap_key": APKey("other", "AP-1F-01")}); got.Result.Total != 0 {
			t.Fatal(got)
		}
		if got := read(map[string]any{"table": "radios", "min_usage_percent": 82}); got.Result.Total != 1 || *got.Result.Rows[0].UsagePercent != 82 {
			t.Fatal(got)
		}
		page := read(map[string]any{"table": "radios", "ap_key": key, "min_usage_percent": 0, "limit": 1})
		if page.Result.Total != 2 || len(page.Next) != 1 || page.Next[0].Operation != "wireless.model" {
			t.Fatal(page)
		}
		next := page.Next[0].Arguments
		if next["ap_key"] != key || next["min_usage_percent"] != float64(0) || next["offset"] != float64(1) || next["environment"] != base["environment"] || next["collection_id"] != req.Ref.ID || next["device_key"] != req.DeviceKey {
			t.Fatal(next)
		}
		if got := read(next); got.Result.Rows[0].RadioID != 2 || len(got.Next) != 0 {
			t.Fatal(got)
		}
	}
}

func TestModelRejectsInvalidSelectorsBeforeReading(t *testing.T) {
	t.Parallel()
	item := modelOperation(scope{bound: true, environment: "lab"})
	for _, args := range []map[string]any{
		{"mac": ""}, {"mac": "0000-0000-0000"}, {"mac": "01:00:00:00:00:01"}, {"mac": "aabb*"},
		{"ip": "0.0.0.0"}, {"ip": "ff02::1"}, {"ip": "fe80::1%local"}, {"ip": "192.0.2.0/24"},
		{"table": "controller", "mac": "0200-5e10-0001"}, {"table": "coverage", "ip": "192.0.2.10"},
		{"ap_key": "private name"}, {"radio_id": 0}, {"rssi_below": -10}, {"rssi_below": 1.1},
		{"min_usage_percent": 0}, {"table": "radios", "min_usage_percent": 101}, {"table": "aps", "ap_state": "other"},
		{"table": "aps", "radio_id": 1}, {"table": "radios", "ip": "192.0.2.1"}, {"mac": nil}, {"bad_selector": "all"},
	} {
		args["collection_id"] = "test"
		args["device_key"] = "ac"
		if _, err := item.Invoke(t.Context(), args); !errors.Is(err, op.ErrArguments) {
			t.Errorf("%+v: %v", args, err)
		}
	}
}

func TestModelMeasurementGaps(t *testing.T) {
	t.Parallel()
	var s wireless.Snapshot
	s.AccessPoints.Facts = []wireless.AccessPoint{{State: wireless.APRun, Radios: []wireless.Radio{
		{ID: 1, StateUnknown: true}, {ID: 2, Up: true, UsageUnknown: true}, {ID: 3, Up: true}, {ID: 4},
		{ID: 5, Up: true, AdministrativeOnly: true, Usage: 88},
	}}, {State: wireless.APIdle, Radios: []wireless.Radio{{ID: 6, Up: true, Usage: 99}}}}
	s.Capacity = wireless.APCapacity{Licenses: 64, LicensesRemainingUnknown: true}
	s.Clients.Facts = []wireless.Client{{RSSI: 0}, {RSSI: 20}, {RSSI: 19}}
	page := func(table string, f modelFilter) replay.Page[wirelessRow] {
		var p replay.Page[wirelessRow]
		if err := projectRows(context.WithValue(t.Context(), modelFilterKey{}, f), replay.Request{Table: table, Limit: 10}, &s, wirelessRow{}, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	radios := page("radios", modelFilter{})
	if radios.Rows[0].RadioUp != nil || radios.Rows[1].UsagePercent != nil || radios.Rows[2].UsagePercent == nil || *radios.Rows[2].UsagePercent != 0 || *radios.Rows[3].RadioUp {
		t.Fatal(radios)
	}
	if radios.Total != 6 {
		t.Fatalf("lost radio inventory: %d", radios.Total)
	}
	for _, row := range radios.Rows[4:] {
		if row.RadioUp != nil || row.UsagePercent != nil {
			t.Fatalf("unverified operational state yielded a measurement: %+v", row)
		}
	}
	busy := page("radios", modelFilter{MinUsage: new(0)})
	if busy.Total != 1 || busy.Rows[0].RadioID != 3 || !slices.Contains(busy.Gaps, "radio_state_unknown") || !slices.Contains(busy.Gaps, "usage_unknown") {
		t.Fatal(busy)
	}
	weak := page("clients", modelFilter{RSSIBelow: 20})
	if weak.Total != 1 || weak.Rows[0].RSSI != 19 || !slices.Contains(weak.Gaps, "rssi_unknown") {
		t.Fatal(weak)
	}
	ac := page("controller", modelFilter{})
	if a := ac.Rows[0].Controller; a.Remaining != nil || a.RadiosDown != 1 || a.RadiosUnknown != 3 || a.RadiosUp != 2 || a.MeasuredRadios != 1 || *a.MaxUsage != 0 || !slices.Contains(ac.Gaps, "license_capacity_unknown") {
		t.Fatal(ac)
	}
}

func TestModelControllerTrust(t *testing.T) {
	t.Parallel()
	req := radioRequest(t)
	req.Table = "clients"
	req.Member.Receipt.Identity = cache.IdentityMismatch
	got, err := wirelessModel(t.Context(), req)
	if err != nil || got.Total != 0 || !slices.Contains(got.Gaps, "controller_unverified") {
		t.Fatal(got, err)
	}
	rebuilt, err := reproject(t.Context(), req)
	if err != nil || rebuilt.Total != 0 || !slices.Contains(rebuilt.Gaps, "controller_unverified") {
		t.Fatal(rebuilt, err)
	}
	req = radioRequest(t)
	req.Table = "coverage"
	req.Member.Receipt.Failure = failure.CodeTimeout
	for i, d := range req.Member.Receipt.Dimensions {
		if d.Dimension == wireless.DimensionDot1X {
			req.Member.Receipt.Dimensions[i].Status = evidence.StatusFailed
		}
	}
	got, err = wirelessModel(t.Context(), req)
	if err != nil || !got.Rows[0].Status.Complete() || len(got.Rows[1].GapCodes) == 0 || got.Rows[1].Status.Complete() {
		t.Fatal(got, err)
	}
}

func TestUnknownPredicatesDoNotProveAbsence(t *testing.T) {
	t.Parallel()
	mac := wireless.MAC{2, 0, 0, 0, 0, 1}
	var s wireless.Snapshot
	s.Clients.Facts = []wireless.Client{{MAC: mac, IPv4State: wireless.AddressUnknown}}
	s.Dot1X.Facts = []wireless.AuthSession{{MAC: mac, IPv4State: wireless.AddressUnknown}}
	ip := netip.MustParseAddr("192.0.2.10")
	for _, tc := range []struct {
		filter modelFilter
		want   string
	}{
		{modelFilter{MAC: mac, IP: ip}, "ip_unknown"},
		{modelFilter{MAC: mac, RadioID: 1}, "radio_id_unknown"},
		{modelFilter{MAC: mac, APKey: APKey("ac", "ap")}, "ap_key_unknown"},
		{modelFilter{MAC: wireless.MAC{2, 0, 0, 0, 0, 2}, IP: ip}, ""},
	} {
		for _, table := range []string{"clients", "dot1x_sessions"} {
			var page replay.Page[wirelessRow]
			err := projectRows(context.WithValue(t.Context(), modelFilterKey{}, tc.filter), replay.Request{Table: table, Limit: 10}, &s, wirelessRow{}, &page)
			if err != nil || page.Total != 0 || strings.Join(page.Gaps, ",") != tc.want {
				t.Fatalf("%s: %+v %v", table, page, err)
			}
		}
	}
	s.Clients.Facts[0].IPv4State = wireless.AddressAbsent
	var page replay.Page[wirelessRow]
	err := projectRows(context.WithValue(t.Context(), modelFilterKey{}, modelFilter{IP: ip}), replay.Request{Table: "clients", Limit: 10}, &s, wirelessRow{}, &page)
	if err != nil || len(page.Gaps) != 0 || page.Total != 0 {
		t.Fatal(page, err)
	}
}

func TestModelConflictMatchesEitherParticipant(t *testing.T) {
	t.Parallel()
	req := fullRequest(t)
	req.Table = "ip_conflicts"
	for _, mac := range []string{"0600-5e10-0002", "0200-5e10-0077"} {
		f, err := parseModelFilter(map[string]any{"mac": mac, "ip": "192.0.2.11"})
		if err != nil {
			t.Fatal(err)
		}
		page, err := wirelessModel(context.WithValue(t.Context(), modelFilterKey{}, f), req)
		if err != nil || page.Total != 2 || len(page.Gaps) != 0 {
			t.Fatal(page, err)
		}
	}
}

func TestModelSchemaAndInvocationRejectIncompatibleSelectors(t *testing.T) {
	req := radioRequest(t)
	reg, err := op.NewRegistry(OperationsForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		table, field string
		value        any
	}{
		{"controller", "mac", "0200-5e10-0001"},
		{"clients", "min_usage_percent", 70},
		{"aps", "radio_id", 1},
	} {
		t.Run(tc.table, func(t *testing.T) {
			args := map[string]any{"collection_id": req.Ref.ID, "device_key": req.DeviceKey, "table": tc.table, tc.field: tc.value}
			preflight := reg.ValidateArguments("wireless.model", args)
			_, call := reg.Call(t.Context(), "wireless.model", args, nil)
			if !errors.Is(call, op.ErrArguments) {
				t.Fatalf("unexpected invocation result %v", call)
			}
			issue := op.ErrorIssue(call)
			if !errors.Is(preflight, op.ErrArguments) || issue.Field != tc.field || op.ErrorIssue(preflight).Field != tc.field {
				t.Errorf("unexpected selector diagnostic table=%s with %s (field=%q reason=%q)", tc.table, tc.field, issue.Field, issue.Reason)
			}
		})
	}
}
