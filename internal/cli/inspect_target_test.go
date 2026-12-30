package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

func inspectFleet(t *testing.T, bodies ...string) string {
	t.Helper()
	return inspectFleetWithClients(t, "Total number of clients: 0", bodies...)
}

func inspectFleetWithClients(t *testing.T, clients string, bodies ...string) string {
	t.Helper()
	home := labHome(t, ac1+ac2)
	at := time.Now().UTC().Add(-time.Hour)
	col := environment.Collection{ID: "fleet", Module: "wireless", Started: at, Finished: at}
	for i, raw := range bodies {
		d := batchController(fmt.Sprintf("ac%d", i+1), fmt.Sprintf("198.51.100.%d", i+1))
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
			{Command: h3c.CommandAccessPoints, RecordedAt: at, Raw: raw},
			{Command: h3c.CommandClients, RecordedAt: at, Raw: clients},
			{Command: h3c.CommandBSS, RecordedAt: at, Raw: "Current BSS number: 0"},
		}}
		dims := []evidence.Dimension{wireless.DimensionAccessPoints, wireless.DimensionClients, wireless.DimensionBSS}
		r := ops.Receipt(d, h3c.New(h3c.Options{}), dims, c, cache.SourceCollected, nil)
		col.Devices = append(col.Devices, environment.Member{Device: d, Capture: c, Receipt: r})
	}
	layout := nboot.Env{App: "wireless", Home: home}
	if err := environment.Publish(t.Context(), layout.DataRoot(), "lab", col); err != nil {
		t.Fatal(err)
	}
	return home
}

const floorAP = "AP name: lobby\nAP ID: 10\nState: Run\nIP address: 192.0.2.21\nSerial ID: LAB-1\nRadio 1:\n    State: Up\n    Channel usage(%): 31\n"
const otherAP = "AP name: hall\nAP ID: 10\nState: Run\nIP address: 192.0.2.22\nSerial ID: LAB-2\n"

func TestInspectInventoryOnlyHint(t *testing.T) {
	t.Parallel()
	home := inspectFleetWithClients(t, "-----", floorAP, otherAP)
	args := []string{"inspect", "ap", "list", "--ap-id", "10", "--limit", "1", "--select", "id=ac1"}
	code, text, diag := labRun(t, home, args...)
	if code != cli.ExitIncomplete || !strings.Contains(text, "终端表") {
		t.Fatalf("lost the client gap: %d %s %s", code, text, diag)
	}
	var hint string
	for line := range strings.Lines(text) {
		if strings.Contains(line, "--inventory-only") {
			hint = line
		}
	}
	for _, want := range []string{"inspect ap list", "--collection-id fleet", "--ap-id 10", "--limit 1", "--select id=ac1", "--environment lab"} {
		if !strings.Contains(hint, want) {
			t.Fatalf("missing %s in inventory hint: %s", want, text)
		}
	}
	_, cmd, _ := strings.Cut(hint, "wireless ")
	code, text, diag = labRun(t, home, strings.Fields(cmd)...)
	if code != cli.ExitOK || !strings.Contains(text, "192.0.2.21") || strings.Contains(text, "192.0.2.22") {
		t.Fatalf("could not replay the scoped inventory hint: %d %s %s", code, text, diag)
	}
}

func TestInspectTargetShortcuts(t *testing.T) {
	t.Parallel()
	home := inspectFleet(t, floorAP, otherAP)
	dk := cache.DeviceKey(batchController("ac1", "198.51.100.1"), "")
	ak := inspect.APKey(dk, "lobby")
	check := func(args ...string) {
		t.Helper()
		code, text, diag := labRun(t, home, append(args, "--json")...)
		var doc struct {
			Result inspect.Page[inspect.AccessPoint]
		}
		if code != cli.ExitOK || json.Unmarshal([]byte(text), &doc) != nil || doc.Result.Total != 1 || doc.Result.Scope.DeviceKey != dk || doc.Result.Scope.APKey != ak || doc.Result.Scope.CollectionID != "fleet" {
			t.Fatalf("query %v: %d %s %s", args, code, text, diag)
		}
	}
	check("inspect", "ap", "get", "10", "--select", "id=ac1")
	check("inspect", "ap", "get", "192.0.2.21")
	check("inspect", "ap", "get", ak[:12])
	check("inspect", "ap", "get", "--ap", "10", "--ac", dk[:12], "--collection-id", "fleet")
	check("inspect", "ap", "get", "10", "--ac", "198.51.100.1")
	check("inspect", "ap", "get", "--ap-key", ak, "--select", "id=ac1")
	code, text, diag := labRun(t, home, "inspect", "ap", "list")
	for _, want := range []string{ak[:12], dk[:12], "inspect ap get"} {
		if code != cli.ExitOK || !strings.Contains(text, want) {
			t.Fatalf("missing %q: %d %s %s", want, code, text, diag)
		}
	}
	code, text, diag = labRun(t, home, "inspect", "ap", "get", "192.0.2.21")
	if code != cli.ExitOK || !strings.Contains(text, "inspect client list --collection-id fleet") || !strings.Contains(text, "inspect radio list --collection-id fleet") || !strings.Contains(text, "--ap-key "+ak) {
		t.Fatalf("next: %d %s %s", code, text, diag)
	}
}

func TestInspectTargetAmbiguity(t *testing.T) {
	t.Parallel()
	home := inspectFleet(t, floorAP, otherAP)
	args := []string{"inspect", "radio", "list", "--ap", "10", "--radio-id", "1", "--limit", "1"}
	code, text, diag := labRun(t, home, args...)
	if code != cli.ExitIncomplete || strings.Count(text, "inspect radio list --collection-id fleet") != 2 || strings.Count(text, "--radio-id 1") != 2 || !strings.Contains(text, "198.51.100.1") || !strings.Contains(text, "198.51.100.2") || !strings.Contains(text, "192.0.2.22") {
		t.Fatalf("ambiguous: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, append(args, "--exclude", "id=ac2")...)
	if code != cli.ExitOK || !strings.Contains(text, "31") || strings.Contains(text, "192.0.2.22") {
		t.Fatalf("excluded: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, append(args, "--json")...)
	if code != cli.ExitIncomplete || !json.Valid([]byte(text)) || strings.Contains(text, "192.0.2.21") {
		t.Fatalf("machine ambiguity: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, "inspect", "ap", "get", "999", "--select", "id=ac1")
	if code != cli.ExitIncomplete || !strings.Contains(text, "inspect ap list --collection-id fleet") || !strings.Contains(text, "--select id=ac1") {
		t.Fatalf("no match: %d %s %s", code, text, diag)
	}
}

func TestInspectTargetValidation(t *testing.T) {
	t.Parallel()
	home := inspectFleet(t, floorAP, otherAP)
	for _, tc := range []struct{ args, flag string }{
		{"ap get 10 --ap-key test", "--ap-key"}, {"ap get 10 --ap 11", "--ap"},
		{"ap get 10 --ac 198.51.100.1 --device-key test", "--device-key"},
		{"ap get 0", "--ap"}, {"ap get lobby", "--ap"}, {"controller get bad", "--ac"},
		{"client diagnose 192.0.2.10 --target 192.0.2.11", "--target"},
		{"auth sessions 192.0.2.10", "--target"},
	} {
		args := append([]string{"inspect"}, strings.Fields(tc.args)...)
		code, text, diag := labRun(t, home, args...)
		if code != cli.ExitError || !strings.Contains(text+diag, tc.flag) || strings.Contains(text+diag, "required flag(s)") {
			t.Errorf("%s: %d %s %s", tc.args, code, text, diag)
		}
	}
}

func TestInspectTargetKeepsPinnedScope(t *testing.T) {
	t.Parallel()
	home := inspectFleet(t, floorAP, otherAP)
	d := batchController("ac1", "198.51.100.1")
	publishAP(t, home, "next", d, time.Now().UTC().Add(-time.Minute), cache.SourceCollected, strings.Replace(floorAP, "AP ID: 10", "AP ID: 20", 1))
	code, text, diag := labRun(t, home, "inspect", "radio", "list", "--ap", "10", "--limit", "1")
	if code != cli.ExitIncomplete || strings.Count(text, "--ap 10") != 2 || !strings.Contains(text, "--collection-id fleet") || !strings.Contains(text, "--collection-id next") {
		t.Fatalf("batch choice lost target: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, "inspect", "ap", "get", "10", "--collection-id", "fleet", "--ac", "198.51.100.1")
	if code != cli.ExitOK || !strings.Contains(text, "192.0.2.21") || !strings.Contains(text, "--collection-id fleet") || strings.Contains(text, "192.0.2.22") {
		t.Fatalf("historical scope: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, "inspect", "ap", "get", "10", "--ac", "198.51.100.2", "--select", "id=ac1")
	if code != cli.ExitIncomplete || strings.Contains(text+diag, "192.0.2.22") || strings.Contains(text+diag, "--collection-id fleet") {
		t.Fatalf("expanded scope: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, "inspect", "ap", "get", "10", "--ac", "198.51.100.1", "--collection-id", "missing")
	if code != cli.ExitIncomplete || strings.Contains(text, "192.0.2.21") || strings.Contains(text, "自动选用") {
		t.Fatalf("unpinned missing batch: %d %s %s", code, text, diag)
	}
}

func TestInspectTargetRequiresCompleteAPTable(t *testing.T) {
	t.Parallel()
	home := inspectFleet(t, floorAP, "Total number of APs: 1\n")
	code, text, diag := labRun(t, home, "inspect", "ap", "get", "10")
	if code != cli.ExitIncomplete || !strings.Contains(text, "无法确认唯一") || strings.Contains(text, "inspect radio list") {
		t.Fatalf("partial table silently selected first row: %d %s %s", code, text, diag)
	}
}

func TestInspectTargetAuthorization(t *testing.T) {
	t.Parallel()
	home := inspectFleet(t, floorAP, otherAP)
	ctx := (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool { return module == "wireless" && d.ID == "ac1" })
	var stdout, stderr bytes.Buffer
	args := []string{"inspect", "ap", "get", "10", "--environment", "lab", "--select", "ip=198.51.100.1", "--select", "ip=198.51.100.2"}
	code := cli.Run(ctx, args, cli.Env{Home: home, Environ: []string{}, Stdout: &stdout, Stderr: &stderr})
	if code != cli.ExitOK || !strings.Contains(stdout.String(), "192.0.2.21") || strings.Contains(stdout.String()+stderr.String(), "192.0.2.22") {
		t.Fatalf("unauthorized candidate: %d %s %s", code, &stdout, &stderr)
	}
}

func TestInspectionFilterPaging(t *testing.T) {
	t.Parallel()
	home := inspectFleet(t, floorAP, otherAP)
	code, text, diag := labRun(t, home, "inspect", "ap", "list", "--ap-id", "10", "--limit", "1", "--inventory-only")
	if code != cli.ExitOK || !strings.Contains(text, "匹配到多台 AP") || !strings.Contains(text, "--offset 1") || !strings.Contains(text, "--ap-id 10") || !strings.Contains(text, "--inventory-only") || strings.Contains(text, "inspect ap get") {
		t.Fatalf("first row claimed unique: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, "inspect", "collection", "resolve", "--operation", "risk.summary", "--rule", "wireless.ap_not_running")
	if code != cli.ExitOK || !strings.Contains(text, "fleet") || !strings.Contains(text, "建议选用") {
		t.Fatalf("rule coverage: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, "inspect", "risk", "summary", "--rule", "wireless.ap_not_running")
	if code != cli.ExitOK || !strings.Contains(text, "自动选用") || !strings.Contains(text, "fleet") {
		t.Fatalf("rule batch: %d %s %s", code, text, diag)
	}
}
