package h3c_test

import (
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestEmptyStationTables(t *testing.T) {
	t.Parallel()
	for _, table := range []struct {
		dim            evidence.Dimension
		command, total string
	}{
		{dim: wireless.DimensionClients, command: h3c.CommandClients, total: "Total number of clients"},
		{dim: wireless.DimensionMAC, command: h3c.CommandMAC, total: "Total connections"},
		{dim: wireless.DimensionDot1X, command: h3c.CommandDot1X, total: "Total connections"},
	} {
		t.Run(string(table.dim), func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name, raw string
				want      evidence.Status
			}{
				{name: "separator", raw: "-----", want: evidence.StatusPartial},
				{name: "framed separator", raw: table.command + "\n-----\n<AC>", want: evidence.StatusPartial},
				{name: "explicit zero", raw: table.total + ": 0\n-----", want: evidence.StatusComplete},
				{name: "empty response", raw: table.command + "\n<AC>", want: evidence.StatusComplete},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					got, n, issues := reply(table.command, tc.raw, "").Observed(table.dim)
					if got != tc.want || n != 0 || !got.Complete() && len(issues) == 0 {
						t.Fatalf("status %s, rows %d, issues %v", got, n, issues)
					}
				})
			}
		})
	}
}

func TestFlatTableTotals(t *testing.T) {
	t.Parallel()
	const client = "MAC address: 0200-5e10-0001\n"
	const session = "User " + client
	const bss = "AP name: LAB\nBSSID: 0200-5e10-0011\nRadio ID: 1\n"
	for _, table := range []struct {
		dim                 evidence.Dimension
		command, total, row string
	}{
		{wireless.DimensionClients, h3c.CommandClients, "Total   number of clients: ", client},
		{wireless.DimensionDot1X, h3c.CommandDot1X, "TOTAL\tconnections: ", session},
		{wireless.DimensionMAC, h3c.CommandMAC, "Total  connections: ", session},
		{wireless.DimensionBSS, h3c.CommandBSS, "Current BSS\tnumber: ", bss},
	} {
		t.Run(string(table.dim), func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				body, issue string
			}{
				{table.total + "1\n" + table.row, ""},
				{table.row + table.total + "0", "count_mismatch"},
				{table.row + table.total + "1x", "invalid_count"},
				{table.row + table.total + "1\n" + table.total + "1", "duplicate_count"},
			} {
				status, n, issues := reply(table.command, tc.body, "").Observed(table.dim)
				if n != 1 || status.Complete() != (tc.issue == "") ||
					tc.issue != "" && (len(issues) != 1 || issues[0].Code != tc.issue) {
					t.Errorf("status %s, rows %d, issues %+v, want %q", status, n, issues, tc.issue)
				}
			}
		})
	}
}
