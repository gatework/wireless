package h3c_test

import (
	"maps"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestAPTunnelRole(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body string
		want       wireless.TunnelRole
		extra      map[string]string
		conflict   bool
	}{
		{
			name: "master", body: "State: Run\nBackup type: Master\nPoE status: Enabled",
			want: wireless.TunnelMaster, extra: map[string]string{"Backup type": "Master", "PoE status": "Enabled"},
		},
		{
			name: "backup", body: "State: Run\nBackup Type: Backup",
			want: wireless.TunnelBackup, extra: map[string]string{"Backup Type": "Backup"},
		},
		{
			name: "idle", body: "State: Idle\nBackup type: Idle",
			want: wireless.TunnelIdle, extra: map[string]string{"Backup type": "Idle"},
		},
		{name: "missing", body: "State: Run", want: wireless.TunnelUnknown},
		{name: "radio only", body: "State: Run\nRadio 1:\n    Backup type: Master", want: wireless.TunnelUnknown},
		{
			name: "unrecognized", body: "Backup type: Secondary",
			want: wireless.TunnelUnknown, extra: map[string]string{"Backup type": "Secondary"},
		},
		{
			name: "explicit unknown", body: "Backup Type: Unknown",
			want: wireless.TunnelUnknown, extra: map[string]string{"Backup Type": "Unknown"},
		},
		{
			name: "agreeing aliases", body: "Backup type: Master\nBackup Type: MASTER",
			want: wireless.TunnelMaster, extra: map[string]string{"Backup type": "Master", "Backup Type": "MASTER"},
		},
		{
			name: "conflicting aliases", body: "Backup type: Master\nBackup Type: Backup",
			want: wireless.TunnelUnknown, extra: map[string]string{"Backup type": "Master", "Backup Type": "Backup"},
			conflict: true,
		},
		{
			name: "later duplicate cannot restore role", body: "Backup type: Master\nBackup type: Backup\nBackup type: Master",
			want: wireless.TunnelUnknown, extra: map[string]string{"Backup type": "Master"}, conflict: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := reply(h3c.CommandAccessPoints, "AP name: lab\n"+tc.body, "").AccessPoints
			if len(got.Facts) != 1 || got.Facts[0].TunnelRole != tc.want || !maps.Equal(got.Facts[0].Extra, tc.extra) {
				t.Fatalf("role or original fields lost: %+v", got.Facts)
			}
			if tc.conflict {
				if got.Status != evidence.StatusPartial || len(got.Issues) == 0 || got.Issues[0].Code != "conflicting_field" {
					t.Fatalf("missing conflict evidence: %s %+v", got.Status, got.Issues)
				}
			} else if !got.Status.Complete() {
				t.Fatalf("unrelated fields lost coverage: %s %+v", got.Status, got.Issues)
			}
		})
	}
}

func TestAPTableTotals(t *testing.T) {
	t.Parallel()
	const row = "AP name: lab\nAP ID: 1\n"
	const total = "Total number of APs: "
	for _, tc := range []struct {
		name, body, issue string
		status            evidence.Status
	}{
		{name: "matching", body: row + total + "1", status: evidence.StatusComplete},
		{name: "normalized", body: row + "total   NUMBER of aps: 1", status: evidence.StatusComplete},
		{name: "drift", body: row + total + "2", issue: "count_drift", status: evidence.StatusComplete},
		{name: "contradiction", body: row + total + "0", issue: "count_mismatch", status: evidence.StatusPartial},
		{name: "missing rows", body: row + total + "10", issue: "count_mismatch", status: evidence.StatusPartial},
		{name: "malformed", body: row + total + "1x", issue: "invalid_count", status: evidence.StatusPartial},
		{name: "repeated", body: total + "1\n" + row + total + "1", issue: "duplicate_count", status: evidence.StatusPartial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := reply(h3c.CommandAccessPoints, tc.body, "").AccessPoints
			if got.Status != tc.status || len(got.Facts) != 1 || len(got.Facts[0].Extra) != 0 {
				t.Fatalf("status %s, APs %+v", got.Status, got.Facts)
			}
			if tc.issue == "" {
				if len(got.Issues) != 0 {
					t.Errorf("unexpected issues %v", got.Issues)
				}
				return
			}
			if len(got.Issues) != 1 || got.Issues[0].Code != tc.issue {
				t.Errorf("issues %v, want %s", got.Issues, tc.issue)
			}
		})
	}
}

func TestAPHardwareAddressEvidence(t *testing.T) {
	t.Parallel()
	const body = "AP name: lab\nState: Idle\nSerial ID: LAB-ONE\nMAC address: "
	for _, raw := range []string{"", "Not configured", "N/A", "Unknown", "Not available", "0200-5e10-0010"} {
		obs := reply(h3c.CommandAccessPoints, body+raw, "").AccessPoints
		wantMissing := raw != "0200-5e10-0010"
		if !obs.Status.Complete() || len(obs.Issues) != 0 || len(obs.Facts) != 1 || obs.Facts[0].MAC.IsZero() != wantMissing {
			t.Errorf("unexpected AP identity for %q: %+v", raw, obs)
		}
	}
	for _, raw := range []string{"0200-5e10-00zz", "0100-5e10-0010", "0000-0000-0000"} {
		obs := reply(h3c.CommandAccessPoints, body+raw, "").AccessPoints
		if obs.Status != evidence.StatusPartial || len(obs.Issues) != 1 || obs.Issues[0].Code != "invalid_mac" ||
			len(obs.Facts) != 1 || obs.Facts[0].Serial != "LAB-ONE" {
			t.Errorf("malformed AP MAC %q supplied unqualified evidence: %+v", raw, obs)
		}
	}
}

func TestAPRecordBoundaries(t *testing.T) {
	t.Parallel()
	const row = "AP name: LAB\nState: Run\nMAC address: 0200-5e10-0010\nSerial ID: LAB-ONE\n"
	for _, tc := range []struct {
		name, raw string
		rows      int
	}{
		{name: "orphan role", raw: row + "-----\nBackup type: Master", rows: 1},
		{name: "orphan identity", raw: row + "-----\nAP ID: 42", rows: 1},
		{name: "missing name", raw: "Total number of APs: 0\nState: Run"},
		{name: "misplaced name", raw: "Total number of APs: 0\n  AP name: LAB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := reply(h3c.CommandAccessPoints, tc.raw, "").AccessPoints
			if got.Status != evidence.StatusPartial || len(got.Facts) != tc.rows || len(got.Issues) == 0 {
				t.Fatalf("orphan AP field accepted: status %s, rows %d, issues %v", got.Status, len(got.Facts), got.Issues)
			}
			if tc.rows != 0 && (got.Facts[0].TunnelRole != wireless.TunnelUnknown || got.Facts[0].ID != 0) {
				t.Fatalf("fields crossed AP boundary: %+v", got.Facts[0])
			}
		})
	}
}

func TestAPInternalSeparators(t *testing.T) {
	t.Parallel()
	const raw = "AP name: LAB\nState: Run\n-----\nRadio 1:\n    -----\n    State: Up\n" +
		"    Backup type: Master\n-----\nRadio 2:\n    State: Down\n-----\nAP name: LAB2\nState: Idle"
	got := reply(h3c.CommandAccessPoints, raw, "").AccessPoints
	if !got.Status.Complete() || len(got.Facts) != 2 || len(got.Facts[0].Radios) != 2 ||
		got.Facts[0].TunnelRole != wireless.TunnelUnknown || !got.Facts[0].Running() {
		t.Fatalf("lost AP or radio scope: %+v", got)
	}
}

func TestAPCapacityOutsideRows(t *testing.T) {
	t.Parallel()
	const summary = "Total number of APs: 1\nTotal number of connected APs: 1\n" +
		"Maximum supported APs: 30\nTotal AP licenses: 10\nRemaining local AP licenses: 9\n"
	const row = "AP name: LAB\nState: Run\n"
	for _, body := range []string{summary + row, row + summary, row + "-----\n" + summary} {
		got := reply(h3c.CommandAccessPoints, body, "")
		c := got.Capacity
		if !got.AccessPoints.Status.Complete() || len(got.AccessPoints.Facts) != 1 ||
			len(got.AccessPoints.Facts[0].Extra) != 0 || c.Total != 1 || c.Connected != 1 || c.Max != 30 ||
			c.Licenses != 10 || c.LicensesRemaining != 9 || c.LicensesRemainingUnknown {
			t.Fatalf("unexpected capacity %+v, table %+v", c, got.AccessPoints)
		}
	}
	empty := reply(h3c.CommandAccessPoints, "Total number of APs: 0\n-----\nVendor capability: yes", "")
	if !empty.AccessPoints.Status.Complete() || len(empty.AccessPoints.Facts) != 0 {
		t.Fatalf("lost explicit empty inventory %+v", empty.AccessPoints)
	}
}
