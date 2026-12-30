package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/cli"
)

func TestPatrolScopesAndOfflineReview(t *testing.T) {
	req, _ := lab(t)
	reg, err := op.NewRegistry(OperationsForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	item, ok := reg.Lookup("wireless.patrol")
	if grant, scope := item.ManagedAccess(); !ok || grant != "read" || scope != "device_filter" || item.Effect != "read" {
		t.Fatal(item.ID)
	}
	if _, err := reg.Call(t.Context(), item.ID, nil, nil); !errors.Is(err, op.ErrDenied) {
		t.Fatalf("missing auth: %v", err)
	}
	for _, allow := range []bool{true, false} {
		ctx := item.WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool {
			return module == "wireless" && d.ID == "ac1" && (allow || d.Labels["password"] == "")
		})
		doc, err := reg.Call(ctx, item.ID, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		for _, private := range []string{"SN0001", "AP-1F-01", "alice", "should-not-leak", "192.0.2.1", "display wlan", "Staff"} {
			if bytes.Contains(data, []byte(private)) {
				t.Fatalf("exposed %s", private)
			}
		}
		p := doc["result"].(patrol.Page)
		if len(p.Reports) != 1 {
			t.Fatal(p)
		}
		r := p.Reports[0]
		if !allow {
			if r.Checked != 0 || r.After != "" || bytes.Contains(data, []byte(req.Ref.ID)) {
				t.Fatalf("archived identity bypass: %+v", p)
			}
			continue
		}
		if r.Checked != 1 || r.After != req.Ref.ID || r.Comparable || r.Source != "wireless_offline_review" || !slices.ContainsFunc(p.Items, func(it patrol.Item) bool {
			return it.Rule == string(health.RuleRadioBusy) && it.Status == "fail" && it.Change == "incomparable"
		}) {
			t.Fatalf("bad review: %+v", p)
		}
	}
	var out, diagnostic bytes.Buffer
	env := cli.Env{Home: os.Getenv("HOME"), Environ: os.Environ(), Stdout: &out, Stderr: &diagnostic}
	code := cli.Run(t.Context(), []string{"patrol", "--environment", "lab", "--json"}, env)
	var doc struct{ Result patrol.Page }
	if code != term.ExitError || json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Result.Reports) != 1 || doc.Result.Reports[0].After != req.Ref.ID || doc.Result.Failures == 0 {
		t.Fatalf("code %d: %s / %s", code, &out, &diagnostic)
	}
	for _, arg := range []string{"--live", "--select=ac1", "--snapshot=latest", "--after=bad"} {
		if code := cli.Run(t.Context(), []string{"patrol", arg}, env); code != term.ExitUsage {
			t.Errorf("accepted %q, code %d", arg, code)
		}
	}
}
