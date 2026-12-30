package cli_test

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

// In this synthetic export both ACs report the same first client and
// unrelated second claims. The lower address is the backup for the AP.
func tunnelExport(t *testing.T) string {
	t.Helper()
	st, err := snapshot.Open(snapshotRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	original, ok, err := st.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
	if err != nil || !ok {
		t.Fatal("fixture", err)
	}
	root := t.TempDir()
	dest, err := snapshot.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	for i, role := range []string{"Backup", "Master"} {
		c := original
		c.Outputs = slices.Clone(c.Outputs)
		if i == 1 {
			c.Host, c.Prompt = netip.MustParseAddr("198.51.100.2"), "<AC-2>"
		}
		for j := range c.Outputs {
			o := &c.Outputs[j]
			o.RecordedAt = o.RecordedAt.Add(time.Duration(i) * time.Second)
			o.Raw = strings.ReplaceAll(o.Raw, "<AC-1>", c.Prompt)
			if o.Command == h3c.CommandAccessPoints {
				const run = "State                         : Run"
				const idle = "State                         : Idle"
				o.Raw = strings.Replace(o.Raw, run, run+"\nBackup type: "+role, 1)
				o.Raw = strings.Replace(o.Raw, idle, idle+"\nBackup type: Idle", 1)
			}
		}
		if err := dest.Save(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestTunnelQueriesOnFixedSnapshot(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	id := importRuntime(t, home, tunnelExport(t))
	read := func(result any, args ...string) {
		t.Helper()
		code, out, diag := labRun(t, home, append(args, "--snapshot", id, "--json")...)
		doc := struct {
			Result any `json:"result"`
		}{result}
		if code != cli.ExitOK || json.Unmarshal([]byte(out), &doc) != nil {
			t.Fatalf("%v: exit %d: %s %s", args, code, diag, out)
		}
	}
	var summary struct {
		Controllers []struct{ Clients int }
		SSIDs       []struct{ Clients int }
		Tunnels     wireless.TunnelTotals
	}
	read(&summary, "summary")
	n := 0
	for _, row := range summary.SSIDs {
		n += row.Clients
	}
	if len(summary.Controllers) != 2 || summary.Controllers[0].Clients != 2 || summary.Controllers[1].Clients != 2 ||
		summary.Tunnels.APs != 2 || summary.Tunnels.RunningAPs != 1 || summary.Tunnels.IdleReplicas != 1 ||
		summary.Tunnels.Associations != 3 || n != 3 {
		t.Fatalf("summary = %+v", summary)
	}
	var aps []wireless.APView
	read(&aps, "ap")
	if len(aps) != 2 {
		t.Fatal("AP count", len(aps))
	}
	var r wireless.Result
	read(&r, "find", "192.0.2.10")
	if len(r.Clients) != 1 || r.Clients[0].Controller.Host != "198.51.100.2" || len(r.Clients[0].Elsewhere) > 0 {
		t.Fatal("find", r)
	}
	var rf struct {
		Channels []struct{ Controller wireless.Controller }
	}
	read(&rf, "rf")
	if len(rf.Channels) != 2 || rf.Channels[0].Controller.Host != "198.51.100.2" || rf.Channels[1].Controller.Host != "198.51.100.2" {
		t.Fatal("channels", rf)
	}
	read(&aps, "ap", "--select", "id=ac1")
	if len(aps) != 2 || aps[1].AP.TunnelRole != wireless.TunnelBackup {
		t.Fatal("lost selected backup", aps)
	}
	code, out, diag := labRun(t, home, "summary", "--snapshot", id)
	if code != cli.ExitOK || !strings.Contains(out, "终端副本 1") || !strings.Contains(out, "原始 4") {
		t.Fatal(code, out, diag)
	}
}

func TestWeakFilterPreservesStandbyOnlyClient(t *testing.T) {
	t.Parallel()
	for _, mirrored := range []bool{false, true} {
		root := tunnelExport(t)
		st, err := snapshot.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		backup, ok, err := st.Load(t.Context(), netip.MustParseAddr("198.51.100.1"))
		if !ok || err != nil {
			t.Fatal("backup", err)
		}
		for i := range backup.Outputs {
			o := &backup.Outputs[i]
			if o.Command != h3c.CommandClients {
				continue
			}
			o.Raw = strings.Replace(o.Raw, "RSSI                              : 42", "RSSI                              : 8", 1)
			if !mirrored {
				o.Raw = strings.Replace(o.Raw, "0200-5e10-0001", "0200-5e10-0009", 1)
			}
		}
		if err := st.Save(t.Context(), backup); err != nil {
			t.Fatal(err)
		}
		home := labHome(t, ac1+ac2)
		id := importRuntime(t, home, root)
		var list struct{ Result []wireless.APView }
		_, text, _ := labRun(t, home, "ap", "--weak", "10", "--snapshot", id, "--json")
		if err := json.Unmarshal([]byte(text), &list); err != nil {
			t.Fatal(err)
		}
		if mirrored && len(list.Result) != 0 || !mirrored && (len(list.Result) != 1 || list.Result[0].Controller.Host != backup.Host.String()) {
			t.Errorf("weak list, mirrored=%v: got %d APs", mirrored, len(list.Result))
		}
		var detail struct{ Result []wireless.APDetail }
		code, text, _ := labRun(t, home, "ap", "AP-1F-01", "--weak", "10", "--snapshot", id, "--json")
		if err := json.Unmarshal([]byte(text), &detail); code != cli.ExitOK || err != nil || len(detail.Result) != 1 {
			t.Fatalf("weak details: %d %v %d", code, err, len(detail.Result))
		}
		d := detail.Result[0]
		if mirrored && len(d.Clients) != 0 || !mirrored && (len(d.Clients) != 1 || d.Controller.Host != backup.Host.String() || d.Clients[0].Controller != d.Controller) {
			t.Errorf("weak details, mirrored=%v: got %d stations on %s", mirrored, len(d.Clients), d.Controller.Host)
		}
	}
}
