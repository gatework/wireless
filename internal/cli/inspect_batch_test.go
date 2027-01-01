package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/vendors/h3c"
)

const batchAPs = "AP name: lobby\nAP ID: 10\nState: Run\nSerial ID: LAB-1\nAP name: hall\nAP ID: 11\nState: Idle\nSerial ID: LAB-2\n"

func batchController(id, host string) device.Device {
	return device.Device{ID: id, Mgmt: netip.MustParseAddr(host), Platform: h3c.Platform}
}

func TestInspectAPBatchShortcut(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	now := time.Now().UTC().Add(-time.Hour)
	d := batchController("ac1", "198.51.100.1")
	publishAP(t, home, "old", d, now.Add(-time.Hour), cache.SourceCollected, strings.ReplaceAll(batchAPs, "Run", "Idle"))
	publishAP(t, home, "new", d, now, cache.SourceCollected, batchAPs)
	args := []string{"inspect", "ap", "list", "--limit", "1", "--select", "id=ac1", "--exclude", "id=ac2"}
	code, text, diag := labRun(t, home, args...)
	for _, want := range []string{"自动", "采集批次", "new", "Run", "--collection-id new", "--offset 1", "--limit 1", "--environment lab", "--select id=ac1", "--exclude id=ac2", "inspect radio list", "--ap-key"} {
		if code != cli.ExitOK || !strings.Contains(text, want) {
			t.Fatalf("missing %q: exit=%d %s %s", want, code, text, diag)
		}
	}
	code, body, diag := labRun(t, home, append(args, "--json")...)
	var page struct {
		Result inspect.Page[inspect.AccessPoint]
	}
	if code != cli.ExitOK || json.Unmarshal([]byte(body), &page) != nil || page.Result.Scope.CollectionID != "new" || page.Result.Total != 2 || page.Result.NextOffset != 1 {
		t.Fatalf("auto page: %d %s %s", code, body, diag)
	}
	code, explicit, _ := labRun(t, home, append(args, "--collection_id", "new", "--json")...)
	var pinned, automatic map[string]any
	if json.Unmarshal([]byte(explicit), &pinned) != nil || json.Unmarshal([]byte(body), &automatic) != nil {
		t.Fatal("invalid inspection envelope")
	}
	delete(pinned, "request_id")
	delete(automatic, "request_id")
	if code != cli.ExitOK || !reflect.DeepEqual(pinned, automatic) {
		t.Fatalf("machine page changed: %d %s", code, explicit)
	}
	code, text, diag = labRun(t, home, append(args, "--collection-id", "old")...)
	if code != cli.ExitOK || !strings.Contains(text, "--collection-id old") || !strings.Contains(text, "Idle") || strings.Contains(text, "自动选用") {
		t.Fatalf("explicit batch: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, "inspect", "controller", "list")
	if code != cli.ExitOK || !strings.Contains(text, "--collection-id new") || !strings.Contains(text, "198.51.100.1") {
		t.Fatalf("discovery: %d %s %s", code, text, diag)
	}
}

func TestInspectAPBatchScope(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	now := time.Now().UTC().Add(-time.Hour)
	publishAP(t, home, "first", batchController("ac1", "198.51.100.1"), now, cache.SourceCollected, batchAPs)
	publishAP(t, home, "second", batchController("ac2", "198.51.100.2"), now.Add(time.Minute), cache.SourceCollected, batchAPs)
	args := []string{"inspect", "ap", "list", "--limit", "1"}
	code, text, diag := labRun(t, home, args...)
	if code == cli.ExitOK || !strings.Contains(text, "--collection-id first") || !strings.Contains(text, "--collection-id second") || !strings.Contains(text, "--limit 1") {
		t.Fatalf("mixed scope: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, append(args, "--select", "id=ac1")...)
	if code != cli.ExitOK || !strings.Contains(text, "--collection-id first") || strings.Contains(text+diag, "second") {
		t.Fatalf("selected scope: %d %s %s", code, text, diag)
	}
	ctx := (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool {
		return module == "wireless" && d.ID == "ac1"
	})
	var stdout, stderr bytes.Buffer
	args = append(args, "--environment", "lab")
	code = cli.Run(ctx, args, cli.Env{Home: home, Environ: []string{}, Stdout: &stdout, Stderr: &stderr})
	if code != cli.ExitOK || !strings.Contains(stdout.String(), "--collection-id first") || strings.Contains(stdout.String()+stderr.String(), "second") {
		t.Fatalf("authorized scope: %d %s %s", code, &stdout, &stderr)
	}
}

func TestInspectBatchGuidance(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	for _, tc := range []struct{ cmd, want string }{
		{"ap list", "inspect controller list"},
		{"ap list --collection-id unknown", "inspect controller list"},
		{"ap list --collection-id=", "--collection-id"},
		{"ap list --collection-id=bad!", "inspect controller list"},
		{"ap list --ap-ip 192.0.2.0/24", "--ap-ip"},
		{"controller list --mgmt-ip invalid", "--mgmt-ip"},
		{"collection resolve", "--operation"},
		{"collection resolve --operation ap.list --rule wireless.radio_busy", "--rule"},
		{"risk summary --confirmation invalid", "--confirmation"},
		{"ap list --limit 101", "--limit 每页 1 至 100"},
		{"ap list --limit 0", "1 至 100"},
		{"ap list --device-key=", "inspect controller list"},
		{"ap get", "inspect controller list"},
		{"ap get --device-key ac1", "inspect ap list"},
		{"client diagnose", "--target"},
		{"client diagnose --target invalid", "--target"},
		{"ap list --live", "--live"},
		{"risk compare", "inspect assessment list"},
		{"risk compare --before old", "--after"},
		{"risk compare --after new", "--before"},
		{"risk compare --before= --after new", "inspect assessment list"},
		{"risk compare --offset 1", "翻页"},
		{"risk compare --rule invalid", "--rule"},
	} {
		args := append([]string{"inspect"}, strings.Fields(tc.cmd)...)
		code, text, diag := labRun(t, home, args...)
		if code == cli.ExitOK || !strings.Contains(text+diag, tc.want) || strings.Contains(text+diag, "required flag(s)") {
			t.Errorf("%q expected %s: %d %s %s", tc.cmd, tc.want, code, text, diag)
		}
	}
}

func TestInspectBatchMissingController(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	d := batchController("ac1", "198.51.100.1")
	publishAP(t, home, "one", d, time.Now().UTC().Add(-time.Hour), cache.SourceCollected, batchAPs)
	args := []string{"inspect", "ap", "list", "--limit", "1"}
	code, text, diag := labRun(t, home, args...)
	if code != cli.ExitIncomplete || !strings.Contains(text, "--collection-id one") || !strings.Contains(text, "1 台") || strings.Contains(text, "自动选用") {
		t.Fatalf("partial scope: %d %s %s", code, text, diag)
	}
	key := cache.DeviceKey(d, "")
	code, text, diag = labRun(t, home, append(args, "--device-key", key)...)
	if code != cli.ExitOK || !strings.Contains(text, "自动选用") || !strings.Contains(text, "--device-key "+key) {
		t.Fatalf("pinned device: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, append(args, "--json")...)
	if code != cli.ExitIncomplete || !json.Valid([]byte(text)) || strings.Contains(text, "自动选用") {
		t.Fatalf("machine mode: %d %s %s", code, text, diag)
	}
}

func TestInspectPeerBatchScope(t *testing.T) {
	t.Parallel()
	home := inspectFleet(t, floorAP)
	key := cache.DeviceKey(batchController("ac1", "198.51.100.1"), "")
	for _, anchor := range [][]string{{"--ac", "198.51.100.1"}, {"--device-key", key}} {
		args := append([]string{"inspect", "ap", "peers", "--ap", "10"}, anchor...)
		code, text, diag := labRun(t, home, args...)
		if code != cli.ExitIncomplete || strings.Contains(text, "自动选用") ||
			!strings.Contains(text, "2 台") || !strings.Contains(text, "--collection-id fleet") ||
			!strings.Contains(text, "--device-key "+key) || !strings.Contains(text, "--ap 10") {
			t.Fatalf("incomplete peer selection: %d %s %s", code, text, diag)
		}
		code, text, diag = labRun(t, home, append(args, "--collection-id", "fleet")...)
		if code != cli.ExitIncomplete || !strings.Contains(text, "无法确认对端") {
			t.Fatalf("explicit peer inspection: %d %s %s", code, text, diag)
		}
	}
	other := batchController("ac2", "198.51.100.2")
	publishAP(t, home, "peer-only", other, time.Now().UTC().Add(-time.Minute), cache.SourceCollected, otherAP)
	code, text, diag := labRun(t, home, "inspect", "ap", "peers", "--ac", "198.51.100.1", "--ap", "10")
	if code != cli.ExitIncomplete || !strings.Contains(text, "--collection-id fleet") ||
		strings.Contains(text, "peer-only") || strings.Contains(text, "inspect controller list --device-key") {
		t.Fatalf("suggested a batch without the requested controller: %d %s %s", code, text, diag)
	}
}

func TestInspectRiskBatchGuidance(t *testing.T) {
	t.Parallel()
	home := inspectFleet(t, floorAP, otherAP)
	code, text, diag := labRun(t, home, "inspect", "risk", "summary", "--rule", "wireless.duplicate_mac")
	if code != cli.ExitOK || !strings.Contains(text, "自动选用") || !strings.Contains(text, "fleet") {
		t.Fatalf("complete fleet: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, "inspect", "risk", "list", "--rule", "wireless.duplicate_mac", "--ac", "198.51.100.1")
	if code != cli.ExitIncomplete || !strings.Contains(text, "至少有两台") || strings.Contains(text, "--collection-id fleet") {
		t.Fatalf("single AC cannot establish duplicates: %d %s %s", code, text, diag)
	}
	for _, cmd := range []string{"risk summary", "risk list --collection-id fleet", "collection resolve --operation risk.list"} {
		args := append([]string{"inspect"}, strings.Fields(cmd)...)
		args = append(args, "--rule", "wireless.pingpong", "--select", "id=ac1")
		code, text, diag = labRun(t, home, args...)
		if code != cli.ExitIncomplete || !strings.Contains(text, "连续漫游历史") ||
			!strings.Contains(text, "roam --environment lab --select id=ac1 --offline") ||
			strings.Contains(text, "inspect controller list") {
			t.Fatalf("history-only rule: %d %s %s", code, text, diag)
		}
		code, text, diag = labRun(t, home, append(args, "--ac", "198.51.100.1")...)
		if code != cli.ExitIncomplete || !strings.Contains(text, "连续漫游历史") || strings.Contains(text, "roam --") {
			t.Fatalf("follow-up broadened a device-specific query: %d %s %s", code, text, diag)
		}
	}
}

func TestInspectBatchFailedAttempt(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	d := batchController("ac1", "198.51.100.1")
	at := time.Now().UTC().Add(-time.Hour)
	publishAP(t, home, "usable", d, at, cache.SourceCollected, batchAPs)
	at = at.Add(time.Minute)
	c := capture.Capture{Host: d.Mgmt}
	r := ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionAccessPoints}, c, cache.SourceUnavailable, failure.New(failure.CodeTimeout, "collect"))
	layout := nboot.Env{App: "wireless", Home: home}
	col := environment.Collection{ID: "failed", Module: "wireless", Started: at, Finished: at,
		Devices: []environment.Member{{Device: d, Capture: c, Receipt: r}}}
	if err := environment.Publish(t.Context(), layout.DataRoot(), "lab", col); err != nil {
		t.Fatal(err)
	}
	code, text, diag := labRun(t, home, "inspect", "ap", "list")
	if code != cli.ExitIncomplete || strings.Contains(text, "自动选用") || strings.Contains(text, "--collection-id failed") ||
		!strings.Contains(text, "--collection-id usable") || !strings.Contains(text, "回退") {
		t.Fatalf("failed attempt: %d %s %s", code, text, diag)
	}
	for range 2 {
		doc := evidenceFailure(t, home, "ap.list", "collection_id", "observation_incomplete", "inspect", "ap", "list")
		var page inspect.Page[inspect.CollectionChoice]
		if len(doc.Evidence) != 1 || json.Unmarshal(doc.Evidence[0], &page) != nil || len(page.Rows) != 1 ||
			!page.Rows[0].Fallback || page.Rows[0].Recommended || page.Rows[0].CollectionID != "usable" ||
			len(doc.Actions) != 2 || !strings.Contains(doc.Actions[0].Command, "--collection-id usable") {
			t.Fatalf("repeating discovery must not accept a fallback: %+v %+v", page, doc.Actions)
		}
	}
	code, text, diag = labRun(t, home, "inspect", "controller", "list")
	if code != cli.ExitIncomplete || !strings.Contains(text, "*") || !strings.Contains(text, "--collection-id usable") {
		t.Fatalf("fallback reference: %d %s %s", code, text, diag)
	}
	code, text, diag = labRun(t, home, "coverage", "--verbose")
	if code != cli.ExitIncomplete || !strings.Contains(text, "回退") || !strings.Contains(text, at.UTC().Format("2006-01-02 15:04:05Z")) || !strings.Contains(text, at.Add(-time.Minute).UTC().Format("2006-01-02 15:04:05Z")) {
		t.Fatalf("coverage lost failed attempt or real observation: %d %s %s", code, text, diag)
	}
}

func TestInspectBatchMissingValue(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	args := []string{"--environment", "lab", "inspect", "ap", "list", "--collection-id"}
	code := cli.Run(t.Context(), args, cli.Env{Home: labHome(t, ac1), Environ: []string{}, Program: "./wireless-review", Stdout: &stdout, Stderr: &stderr})
	if code != cli.ExitError || !strings.Contains(stderr.String(), "./wireless-review inspect controller list") {
		t.Fatalf("missing batch: %d %s %s", code, &stdout, &stderr)
	}
}

func TestInspectBatchDiscoveryReadsEveryPage(t *testing.T) {
	t.Parallel()
	var inventory strings.Builder
	var last device.Device
	for i := 1; i <= 101; i++ {
		d := batchController(fmt.Sprintf("ac%d", i), fmt.Sprintf("198.51.100.%d", i))
		fmt.Fprintf(&inventory, "  - {id: %s, platform: h3c_wireless, mgmt: %s}\n", d.ID, d.Mgmt)
		if i == 1 || cache.DeviceKey(d, "") > cache.DeviceKey(last, "") {
			last = d
		}
	}
	home := labHome(t, inventory.String())
	publishAP(t, home, "last-page", last, time.Now().UTC().Add(-time.Hour), cache.SourceCollected, batchAPs)
	code, text, diag := labRun(t, home, "inspect", "ap", "list", "--limit", "1", "--offset", "2")
	if code != cli.ExitIncomplete || !strings.Contains(text, "101 台") || !strings.Contains(text, "--collection-id last-page") || !strings.Contains(text, "--offset 2") {
		t.Fatalf("discovery followed result pagination: %d %s %s", code, text, diag)
	}
}

func TestInspectBatchIncompleteCheck(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1)
	d := batchController("ac1", "198.51.100.1")
	publishAP(t, home, "without-config", d, time.Now().UTC().Add(-time.Hour), cache.SourceCollected, batchAPs)
	key := cache.DeviceKey(d, "")
	code, text, diag := labRun(t, home, "inspect", "ap", "check", "--device-key", key)
	if code != cli.ExitIncomplete || !strings.Contains(text, "只覆盖部分") || !strings.Contains(text, "--collection-id without-config") || strings.Count(text, "--device-key "+key) != 2 {
		t.Fatalf("check missing configuration: %d %s %s", code, text, diag)
	}
}

func TestInspectAPRiskPeerHint(t *testing.T) {
	t.Parallel()
	home := labHome(t, ac1+ac2)
	d := batchController("ac1", "198.51.100.1")
	publishAP(t, home, "historical", d, time.Now().UTC().Add(-time.Hour), cache.SourceCollected, batchAPs)
	publishAP(t, home, "newer", d, time.Now().UTC().Add(-time.Minute), cache.SourceCollected, strings.ReplaceAll(batchAPs, "Idle", "Run"))
	code, text, diag := labRun(t, home, "inspect", "risk", "list", "--rule", "wireless.ap_not_running", "--collection-id", "historical", "--select", "id=ac1", "--exclude", "id=ac2")
	if code != cli.ExitOK {
		t.Fatalf("list: %d %s %s", code, text, diag)
	}
	_, hint, ok := strings.Cut(text, "同批主备登记  wireless ")
	if !ok {
		t.Fatalf("missing peer review: %s", text)
	}
	cmd, _, _ := strings.Cut(hint, "\n")
	deviceKey := cache.DeviceKey(d, "")
	want := []string{"inspect", "ap", "peers", "--collection-id", "historical", "--device-key", deviceKey, "--ap-key", inspect.APKey(deviceKey, "hall"), "--environment", "lab", "--select", "id=ac1", "--exclude", "id=ac2"}
	if cmd != strings.Join(want, " ") {
		t.Fatalf("unexpected review: %s", cmd)
	}
	code, text, diag = labRun(t, home, strings.Fields(cmd)...)
	if code != cli.ExitIncomplete || !strings.Contains(text, "historical") || !strings.Contains(text, "Idle") || !strings.Contains(text, "无法确认对端") {
		t.Fatalf("peer review: %d %s %s", code, text, diag)
	}
}
