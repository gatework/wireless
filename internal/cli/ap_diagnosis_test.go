package cli_test

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestAPStateAndAbnormal(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	id := importRuntime(t, home, snapshotRoot(t))
	for _, tc := range []struct {
		args []string
		want wireless.APState
	}{
		{[]string{"--state", "idle"}, wireless.APIdle},
		{[]string{"--state", "run", "--abnormal"}, wireless.APRun},
		{[]string{"--state", "idle", "--abnormal"}, wireless.APIdle},
	} {
		args := append([]string{"ap", "--snapshot", id, "--json"}, tc.args...)
		code, text, diag := labRun(t, home, args...)
		var doc struct{ Result []wireless.APView }
		if code != cli.ExitOK || json.Unmarshal([]byte(text), &doc) != nil || len(doc.Result) != 1 ||
			doc.Result[0].AP == nil || doc.Result[0].AP.State != tc.want {
			t.Errorf("%v: code=%d, text=%s, diag=%s", tc.args, code, text, diag)
		}
	}
	for _, state := range []string{"", "idle,run", "bogus"} {
		code, _, diag := labRun(t, home, "ap", "--state", state, "--snapshot", id)
		if code != cli.ExitError || !strings.Contains(diag, "state") {
			t.Errorf("state %q: code=%d, diag=%s", state, code, diag)
		}
	}
}

func TestAPAbnormalMissingMeasurements(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	root := snapshotRoot(t)
	st, err := snapshot.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	c, ok, err := st.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
	if err != nil || !ok {
		t.Fatal("fixture", err)
	}
	for i := range c.Outputs {
		o := &c.Outputs[i]
		if o.Command == h3c.CommandAccessPoints {
			// Insufficient Echo requests, one busy radio and one gap.
			o.Raw = strings.NewReplacer(": 10000\n", ": 500\n", ": 40\n", ": N/A\n").Replace(o.Raw)
		}
	}
	if err := st.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	id := importRuntime(t, home, root)
	for _, tc := range []struct {
		args       []string
		code, rows int
	}{
		{nil, cli.ExitOK, 2},
		{[]string{"--state", "idle", "--abnormal"}, cli.ExitOK, 1},
		{[]string{"--state", "run"}, cli.ExitOK, 1},
		{[]string{"--state", "run", "--abnormal"}, cli.ExitIncomplete, 1},
		{[]string{"AP-1F-01", "--abnormal"}, cli.ExitIncomplete, 1},
	} {
		args := append([]string{"ap", "--snapshot", id, "--json"}, tc.args...)
		code, text, diag := labRun(t, home, args...)
		var doc struct {
			Status string
			Result []json.RawMessage
		}
		if json.Unmarshal([]byte(text), &doc) != nil || code != tc.code || len(doc.Result) != tc.rows ||
			(doc.Status == "partial") != (tc.code == cli.ExitIncomplete) {
			t.Errorf("%v got exit %d, status %s, rows %d, diag=%s", tc.args, code, doc.Status, len(doc.Result), diag)
		}
	}
}

func TestAPDiagnosisReadsOnlyComparableHistory(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, before, after, want string
	}{
		{"new idle", "Run", "Idle", "新近离线"},
		{"run observed", "Idle", "Run", "观测到重新 Run，风险恢复待复验"},
		{"different view", "Run", "Idle", "历史  待核实"},
		{"replaced", "Run", "Idle", "历史  待核实"},
		{"reused", "Run", "Idle", "历史  待核实"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := labHome(t, ac1)
			now := time.Now().UTC().Add(-time.Minute)
			for i, state := range []string{tc.before, tc.after} {
				at := now.Add(time.Duration(i-1) * time.Hour)
				d := device.Device{ID: "ac1", Mgmt: netip.MustParseAddr("198.51.100.1"), Platform: h3c.Platform}
				serial, source := "LAB-1", cache.SourceCollected
				if i == 0 {
					switch tc.name {
					case "different view":
						d.Labels = map[string]string{"view": "different"}
					case "replaced":
						serial = "REPLACED"
					case "reused":
						source = cache.SourceReused
					}
				}
				raw := "AP name: lobby\nAP ID: 10\nState: " + state + "\nSerial ID: " + serial + "\n"
				publishAP(t, home, state, d, at, source, raw)
			}
			code, text, diag := labRun(t, home, "ap", "lobby", "--offline")
			if code != cli.ExitOK || !strings.Contains(text, tc.want) || tc.after == "Idle" && !strings.Contains(text, "AP 未运行") {
				t.Fatalf("code=%d got %q, diag=%s, want %q", code, text, diag, tc.want)
			}
		})
	}
}

func TestAPAbnormalRejectsIndependentBatches(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	at := time.Now().UTC().Add(-time.Minute)
	for _, suffix := range []string{"1", "2"} {
		d := device.Device{ID: "ac" + suffix, Mgmt: netip.MustParseAddr("198.51.100." + suffix), Platform: h3c.Platform}
		raw := "AP name: lobby\nAP ID: 10\nState: Run\nSerial ID: LAB-1\nMAC address: 0200-5e20-0010\n" +
			"Backup type: Master\nEcho requests: 5000\nLost echo responses: 0\nRadio 1:\n    State: Up\n    Channel usage(%): 31\n"
		publishAP(t, home, "sweep-"+suffix, d, at, cache.SourceCollected, raw)
	}
	code, text, diag := labRun(t, home, "ap", "lobby", "--offline")
	if code != cli.ExitOK || strings.Count(text, "对端待核实") != 2 || strings.Contains(text, "主备角色冲突") {
		t.Fatalf("unrelated batches paired: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, "ap", "--abnormal", "--offline", "--json")
	var doc struct{ Result []wireless.APView }
	if code != cli.ExitOK || json.Unmarshal([]byte(text), &doc) != nil || len(doc.Result) != 0 {
		t.Fatalf("unrelated batches reported as abnormal: %d %s %s", code, text, diag)
	}
}

func publishAP(t *testing.T, home, id string, d device.Device, at time.Time, source cache.Source, raw string) {
	t.Helper()
	layout := nboot.Env{App: "wireless", Home: home}
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
		{Command: h3c.CommandAccessPoints, RecordedAt: at, Raw: raw},
		{Command: h3c.CommandClients, RecordedAt: at, Raw: "Total number of clients: 0"},
		{Command: h3c.CommandBSS, RecordedAt: at, Raw: "Current BSS number: 0"},
	}}
	dims := []evidence.Dimension{wireless.DimensionAccessPoints, wireless.DimensionClients, wireless.DimensionBSS}
	r := ops.Receipt(d, h3c.New(h3c.Options{}), dims, c, source, nil)
	col := environment.Collection{ID: id, Module: "wireless", Started: at, Finished: at,
		Devices: []environment.Member{{Device: d, Capture: c, Receipt: r}}}
	if err := environment.Publish(t.Context(), layout.DataRoot(), "lab", col); err != nil {
		t.Fatal(err)
	}
}

func TestAPDiagnosisExplainsPairedSnapshot(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	id := importRuntime(t, home, tunnelExport(t))
	code, text, diag := labRun(t, home, "ap", "AP-1F-01", "--snapshot", id)
	if code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, diag)
	}
	for _, want := range []string{"结论", "证据", "主备", "影响", "建议", "198.51.100.1", "198.51.100.2", "82%", "Echo", "历史", "待核实"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in %s", want, text)
		}
	}
	if strings.Index(text, "结论") > strings.Index(text, "序列号") {
		t.Fatalf("diagnosis should precede inventory: %s", text)
	}
	code, text, diag = labRun(t, home, "ap", "AP-2F-01", "--snapshot", id)
	if code != cli.ExitOK || !strings.Contains(text, "两端均为 Idle") || strings.Contains(text, "主隧道") {
		t.Fatalf("invented active role for idle AP: %s %s", text, diag)
	}
	code, text, diag = labRun(t, home, "ap", "AP-1F-01", "--snapshot", id, "--select", "id=ac2")
	if code != cli.ExitOK || !strings.Contains(text, "对端待核实") || strings.Contains(text, "198.51.100.1") {
		t.Fatalf("peer leaked outside controller selection: %s %s", text, diag)
	}
}

func TestAPDiagnosisCountsPhysicalClientsOnStandby(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	root := tunnelExport(t)
	st, err := snapshot.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	c, ok, err := st.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
	if err != nil || !ok {
		t.Fatal("fixture", err)
	}
	// One mirrored client and a second, independent station on the
	// backup. The detail table elides the replica, the local count cannot.
	for i := range c.Outputs {
		o := &c.Outputs[i]
		if o.Command == h3c.CommandClients {
			o.Raw = strings.NewReplacer("AP-1F-02", "AP-1F-01", "0600-5e10-0002", "0600-5e10-0009",
				"AP ID                             : 4", "AP ID                             : 3").Replace(o.Raw)
		}
	}
	if err := st.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	id := importRuntime(t, home, root)
	for _, extra := range [][]string{nil, {"--select", "id=ac1"}, {"--weak", "20"}} {
		args := append([]string{"ap", "AP-1F-01", "--snapshot", id}, extra...)
		code, text, diag := labRun(t, home, args...)
		if code != cli.ExitOK || strings.Count(text, "本控制器观测到的关联终端 2") != 1 ||
			strings.Count(text, "0600-5e10-0009") != 1 || strings.Count(text, "0200-5e10-0001") > 1 {
			t.Fatalf("wrong physical count or duplicated station %v: %d %s %s", extra, code, text, diag)
		}
	}
}

func TestAPAbnormalRetainsStandbyAlert(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	root := tunnelExport(t)
	quietAP(t, root, "198.51.100.2", "Master", 0)
	id := importRuntime(t, home, root)
	code, text, diag := labRun(t, home, "ap", "--state", "run", "--abnormal", "--snapshot", id)
	if code != cli.ExitOK || !strings.Contains(text, "对端 198.51.100.1 报告") ||
		strings.Count(text, "AP-1F-01") != 1 || strings.Contains(text, "AP-2F-01") {
		t.Fatalf("standby alert hidden or double counted: %s %s", text, diag)
	}
}

func TestAPAbnormalRequiresVerifiedRoleConflict(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, role string
		skew       time.Duration
		want       int
	}{
		{"dual master", "Master", 0, 2},
		{"dual backup", "Backup", 0, 2},
		{"asynchronous", "Master", wireless.TunnelWindow + time.Minute, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := labHome(t, ac1+ac2)
			root := tunnelExport(t)
			quietAP(t, root, "198.51.100.1", tc.role, 0)
			quietAP(t, root, "198.51.100.2", tc.role, tc.skew)
			id := importRuntime(t, home, root)
			code, text, diag := labRun(t, home, "ap", "--state", "run", "--abnormal", "--snapshot", id, "--json")
			var doc struct{ Result []wireless.APView }
			if code != cli.ExitOK || json.Unmarshal([]byte(text), &doc) != nil || len(doc.Result) != tc.want {
				t.Fatalf("role conflict filter: code=%d got %d, want %d; %s", code, len(doc.Result), tc.want, diag)
			}
			code, text, diag = labRun(t, home, "ap", "AP-1F-01", "--snapshot", id)
			if code != cli.ExitOK || strings.Contains(text, "主隧道 ") || strings.Count(text, "结论  主备角色冲突") != tc.want ||
				tc.want != 0 && !strings.Contains(text, "--focus redundancy") ||
				tc.want == 0 && !strings.Contains(text, "对端待核实") {
				t.Fatalf("invalid role diagnosis: code=%d %s %s", code, text, diag)
			}
		})
	}
}

// Remove the fixture's Echo and utilization findings to isolate the
// selected tunnel claims. Shift every table together on that controller.
func quietAP(t *testing.T, root, host, role string, skew time.Duration) {
	t.Helper()
	st, err := snapshot.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	c, ok, err := st.Load(t.Context(), netip.MustParseAddr(host))
	if err != nil || !ok {
		t.Fatal("fixture", err)
	}
	for i := range c.Outputs {
		o := &c.Outputs[i]
		o.RecordedAt = o.RecordedAt.Add(skew)
		if o.Command == h3c.CommandAccessPoints {
			o.Raw = strings.NewReplacer(": 300\n", ": 0\n", ": 82\n", ": 30\n",
				"Backup type: Backup", "Backup type: "+role, "Backup type: Master", "Backup type: "+role).Replace(o.Raw)
		}
	}
	if err := st.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
}
