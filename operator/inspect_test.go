package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/internal/inspection"
	"github.com/gatework/wireless/vendors/h3c"
)

func lab(t *testing.T) (replay.Request, string) {
	t.Helper()
	req := radioRequest(t)
	root := replaytest.Publish(t, req)
	config := os.Getenv("GATEWORK_CONFIG_HOME")
	// The synthetic controller prints session times without a zone. Pin
	// its clock in the isolated lab rather than inheriting the host zone.
	if err := os.WriteFile(filepath.Join(config, "wireless.yml"), []byte("timezone: UTC\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(config, "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"lab.yml":       "inventory: inventory.yml\n",
		"inventory.yml": "devices:\n  - {id: ac1, mgmt: 192.0.2.1, platform: h3c_wireless, site: west}\n  - {id: ac2, mgmt: 192.0.2.2, platform: h3c_wireless, site: east}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return req, root
}

func callRead(ctx context.Context, t *testing.T, reg *op.Registry, name string, args map[string]any) map[string]any {
	t.Helper()
	doc, err := reg.Call(ctx, "wireless."+name, args, nil)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: %d bytes", name, len(encoded))
	for _, private := range []string{"AP-1F-01", "SN0001", "should-not-leak", "alice", "Corp", "Staff", "corp-domain", "display wlan", "serial:", "username", "password", "AC-1"} {
		if bytes.Contains(encoded, []byte(private)) {
			t.Fatalf("%s leaks %s", name, private)
		}
	}
	for _, a := range doc["next_actions"].([]inspect.NextAction) {
		if err := reg.ValidateArguments(a.Operation, actionInput(t, a)); err != nil {
			t.Fatalf("bad next action %v: %v", a, err)
		}
	}
	return doc
}

func TestInspectionContract(t *testing.T) {
	req, _ := lab(t)
	reg, err := op.NewRegistry(OperationsForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	ctx := (op.Operation{}).WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool { return module == "wireless" && d.ID == "ac1" })
	argsFor := map[string]any{"operation": "ap.list", "device_key": req.DeviceKey, "collection_id": req.Ref.ID, "ap_key": APKey(req.DeviceKey, "AP-1F-01"), "target": "192.0.2.10", "before": req.Ref.ID, "after": "not-evaluated"}
	for _, spec := range inspection.Specs() {
		item, ok := reg.Lookup("wireless." + spec.Name)
		if grant, scope := item.ManagedAccess(); !ok || grant != "read" || scope != "device_filter" || item.Effect != "read" {
			t.Fatal("invalid access", item.ID)
		}
		args := map[string]any{"limit": 1}
		for k := range strings.FieldsSeq(spec.Required) {
			args[k] = argsFor[k]
		}
		if spec.Name == "service.check" {
			args["target"] = "0200-5e20-0011"
		}
		if _, err := reg.Call(t.Context(), item.ID, args, nil); !errors.Is(err, op.ErrDenied) {
			t.Fatalf("%s no authorization: %v", item.ID, err)
		}
		doc := callRead(ctx, t, reg, spec.Name, args)
		if doc["result"] == nil {
			t.Fatalf("unexpected unavailable: %v", doc)
		}
		switch spec.Name {
		case "controller.list":
			p := doc["result"].(inspect.Page[inspect.Controller])
			if p.Total != 1 || len(p.Rows[0].Dimensions) != 4 {
				t.Fatal(p)
			}
		case "client.list":
			p := doc["result"].(inspect.Page[inspect.Client])
			if p.Total != 2 || p.NextOffset != 1 || p.Rows[0].Object.APKey != argsFor["ap_key"] {
				t.Fatal(p)
			}
		case "client.diagnose":
			p := doc["result"].(inspect.Page[inspect.Diagnosis])
			if p.Total != 1 || !p.Rows[0].Unique || len(p.Rows[0].Findings) == 0 || doc["status"] != "partial" {
				t.Fatal(p)
			}
		case "radio.list":
			p := doc["result"].(inspect.Page[inspect.Radio])
			if p.Total != 2 || p.Rows[0].Usage == nil || *p.Rows[0].Usage != 82 || *p.Rows[0].Bandwidth != 20 {
				t.Fatal(p)
			}
		}
	}
	denied := (op.Operation{}).WithDeviceAuthorization(t.Context(), func(_ string, d device.Device) bool { return d.Site == "west" })
	// The original batch predates the site label. Current membership alone
	// must not allow this user to see it.
	doc := callRead(denied, t, reg, "ap.list", map[string]any{"collection_id": req.Ref.ID})
	if doc["result"] != nil || doc["status"] != "partial" {
		t.Fatal("archived identity overlooked", doc)
	}
}

func TestInspectionCLIAndRegistry(t *testing.T) {
	req, _ := lab(t)
	reg, err := op.NewRegistry(AssistantOperations())
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"environment": "lab", "collection_id": req.Ref.ID, "rule": "wireless.radio_busy"}
	doc := callRead(t.Context(), t, reg, "risk.list", args)
	p := doc["result"].(inspect.Page[inspect.Finding])
	if p.Total != 1 || p.Rows[0].Object.APKey != APKey(req.DeviceKey, "AP-1F-01") || p.Rows[0].Measurement == nil ||
		p.Rows[0].Measurement.Threshold != 70 || p.Rows[0].Measurement.Value != 82 || len(p.Rows[0].EvidenceRefs) != 1 {
		t.Fatal(p)
	}
	var stdout, stderr bytes.Buffer
	code := cli.Run(t.Context(), []string{"inspect", "risk", "list", "--rule", "wireless.radio_busy", "--collection-id", req.Ref.ID, "--environment", "lab", "--json"},
		cli.Env{Stdout: &stdout, Stderr: &stderr, Stdin: strings.NewReader(""), Environ: os.Environ(), Home: os.Getenv("HOME")})
	if code != 0 {
		t.Fatalf("%d: %s %s", code, stdout.String(), stderr.String())
	}
	var got, want map[string]any
	data, err := json.Marshal(doc)
	if err != nil || json.Unmarshal(data, &want) != nil || json.Unmarshal(stdout.Bytes(), &got) != nil {
		t.Fatal("invalid document", err, stdout.String())
	}
	delete(got, "request_id")
	delete(want, "request_id")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CLI result diverges: %v vs %v", got, want)
	}
	raw, err := os.ReadFile("../docs/inspect-example.json")
	if err != nil {
		t.Fatal(err)
	}
	var example map[string]any
	if err := json.Unmarshal(raw, &example); err != nil {
		t.Fatal(err)
	}
	if err := reg.ValidateResult("wireless.risk.list", example); !*updateConfigExamples && err != nil {
		t.Fatal(err)
	}
	delete(example, "request_id")
	if *updateConfigExamples {
		got["request_id"] = "7CGWCYXDDLUWMOZZJG2LQNKV46"
		b, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("../docs/inspect-example.json", append(b, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
		delete(got, "request_id")
	} else if !reflect.DeepEqual(got, example) {
		t.Fatal("published risk example differs from the CLI")
	}
	for _, target := range []string{"alice", "192.0.2.0/24", "02:00", "ff:ff:ff:ff:ff:ff"} {
		if _, err := reg.Call(t.Context(), "wireless.client.diagnose", map[string]any{"environment": "lab", "collection_id": req.Ref.ID, "target": target}, nil); !errors.Is(err, op.ErrArguments) {
			t.Fatal(target, err)
		}
	}
}

func TestInspectionTransitions(t *testing.T) {
	req, root := lab(t)
	for i, id := range []string{req.Ref.ID, "newer"} {
		m := req.Member
		if i == 1 {
			for n := range m.Capture.Outputs {
				m.Capture.Outputs[n].RecordedAt = m.Capture.Outputs[n].RecordedAt.Add(time.Hour)
			}
			m.Receipt = ops.Receipt(m.Device, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionClients, wireless.DimensionAccessPoints, wireless.DimensionDot1X, wireless.DimensionMAC}, m.Capture, cache.SourceCollected, nil)
			c := environment.Collection{Module: "wireless", ID: id, Started: m.Capture.Outputs[0].RecordedAt, Finished: m.Capture.Outputs[3].RecordedAt, Devices: []environment.Member{m}}
			if err := environment.Publish(t.Context(), root, "lab", c); err != nil {
				t.Fatal(err)
			}
		}
		var rows []assess.Observation
		mac, err := wireless.ParseMAC("0200-5e20-0010")
		if err != nil {
			t.Fatal(err)
		}
		hardware := "/mac:" + mac.String()
		const ap = "ap:AP-1F-01"
		for _, tc := range []struct {
			rule                   assess.RuleID
			subject, before, after string
		}{
			{health.RuleRadioBusy, ap + "/radio:1" + hardware, "fail", "pass"},
			{health.RuleRadioBusy, ap + "/radio:2" + hardware, "pass", "fail"},
			{health.RuleLicenseLow, "controller", "fail", "fail"},
			{health.RuleAPEchoLoss, ap + hardware, "fail", "pass"},
			{health.RuleRadioBusy, ap + "/radio:3" + hardware, "fail", "pass"},
			{health.RuleRadioBusy, ap + "/radio:1/serial:SN0001", "fail", "pass"},
			{health.RuleClientNoSession, "client:0200-5e10-0001", "fail", "pass"},
		} {
			n := 1
			if tc.rule == health.RuleClientNoSession {
				n = 0
			}
			o := assess.Observation{DeviceKey: req.DeviceKey, Rule: string(tc.rule), Subject: tc.subject, Policy: string(evidence.DigestString("p1")),
				Status: tc.before, Severity: "medium", ObservedAt: m.Capture.Outputs[n].RecordedAt, ObservationID: environment.ObservationID(id, req.DeviceKey, n)}
			if i == 1 {
				o.Status = tc.after
				if tc.rule == health.RuleAPEchoLoss {
					o.Policy = string(evidence.DigestString("p2"))
				}
			}
			rows = append(rows, o)
		}
		if err := environment.PublishOutcomes(t.Context(), root, "lab", id, rows); err != nil {
			t.Fatal(err)
		}
	}
	reg, err := op.NewRegistry(AssistantOperations())
	if err != nil {
		t.Fatal(err)
	}
	managed, err := op.NewRegistry(OperationsForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	ctx := (op.Operation{}).WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool { return module == "wireless" && d.ID == "ac1" })
	pairs := map[string]any{}
	for _, name := range []string{"assessment.list", "risk.compare"} {
		args := map[string]any{"device_key": req.DeviceKey}
		if name == "risk.compare" {
			args["before"], args["after"] = req.Ref.ID, "newer"
		}
		doc := callRead(ctx, t, managed, name, args)
		if name == "assessment.list" {
			links := doc["next_actions"].([]inspect.NextAction)
			if doc["result_version"] != 2 || len(links) != 1 || links[0].Operation != "wireless.risk.compare" ||
				links[0].Arguments.DeviceKey != req.DeviceKey || links[0].Arguments.Environment != "" ||
				links[0].Arguments.Before != req.Ref.ID || links[0].Arguments.After != "newer" {
				t.Fatalf("unscoped comparison suggestion: %+v", doc)
			}
			replay := callRead(ctx, t, managed, "risk.compare", actionInput(t, links[0]))
			if replay["result"].(inspect.Page[inspect.Transition]).Scope.DeviceKey != req.DeviceKey {
				t.Fatalf("comparison lost the selected controller: %+v", replay)
			}
		}
		recordExchange(pairs, name, args, doc)
	}
	checkConfigExamples(t, pairs)
	list := callRead(t.Context(), t, reg, "assessment.list", map[string]any{"environment": "lab"})
	if page := list["result"].(inspect.Page[inspect.Assessment]); page.Total != 2 || page.Rows[0].CollectionID != "newer" {
		t.Fatal(page)
	}
	pinned := callRead(t.Context(), t, reg, "assessment.list", map[string]any{"environment": "lab", "device_key": req.DeviceKey})
	if links := pinned["next_actions"].([]inspect.NextAction); len(links) != 1 || links[0].Arguments.Environment != "lab" || links[0].Arguments.DeviceKey != req.DeviceKey {
		t.Fatalf("unbound action lost its environment: %+v", links)
	}
	for _, offset := range []int{0, 1} {
		page := callRead(ctx, t, managed, "assessment.list", map[string]any{"device_key": req.DeviceKey, "offset": offset, "limit": 1})
		reasons := page["issues"].([]map[string]any)
		if len(reasons) != 1 || reasons[0]["code"] != "assessment_pair_page_required" {
			t.Fatalf("mistook one page for a single saved round: %+v", page)
		}
		for _, link := range page["next_actions"].([]inspect.NextAction) {
			if link.Operation != "wireless.assessment.list" || link.Arguments.Offset != 1 || link.Arguments.DeviceKey != req.DeviceKey {
				t.Fatalf("suggested a pair across pages: %+v", link)
			}
		}
	}
	doc := callRead(t.Context(), t, reg, "risk.compare", map[string]any{"environment": "lab", "before": req.Ref.ID, "after": "newer"})
	p := doc["result"].(inspect.Page[inspect.Transition])
	counts := map[string]int{}
	for _, row := range p.Rows {
		counts[row.State]++
	}
	if !reflect.DeepEqual(counts, map[string]int{"new": 1, "resolved": 1, "persistent": 1, "incomparable": 4}) || len(p.Observations) != 2 {
		t.Fatal(counts, p)
	}
	absent := callRead(t.Context(), t, reg, "risk.compare", map[string]any{"environment": "lab", "before": req.Ref.ID, "after": "newer", "rule": string(health.RuleRecentConflicts)})
	if absent["status"] != "partial" {
		t.Fatal(absent)
	}
	single := callRead(t.Context(), t, reg, "risk.list", map[string]any{"environment": "lab", "collection_id": req.Ref.ID, "rule": string(health.RuleDuplicateMAC)})
	if single["status"] != "partial" {
		t.Fatal(single)
	}

}

func TestAssistantAPSelectors(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"192.0.2.1", "02:00:5e:10:00:01"} {
		if privateSelector("ap", map[string]any{"target": target}) {
			t.Error(target)
		}
	}
	for _, target := range []string{"AP-1F", "SN0001", "192.0.2.0/24", "02:00"} {
		if !privateSelector("ap", map[string]any{"target": target}) {
			t.Error(target)
		}
	}
}

func actionInput(t *testing.T, a inspect.NextAction) map[string]any {
	t.Helper()
	body, err := json.Marshal(a.Arguments)
	if err != nil {
		t.Fatal(err)
	}
	var args map[string]any
	if err := json.Unmarshal(body, &args); err != nil {
		t.Fatal(err)
	}
	return args
}

func TestInspectionSharedIPFollowup(t *testing.T) {
	const ip = "192.0.2.10"
	req, root := lab(t)
	m := req.Member
	for i := range m.Capture.Outputs {
		out := &m.Capture.Outputs[i]
		if out.Command == h3c.CommandClients {
			out.Raw = strings.Replace(out.Raw, "192.0.2.11", ip, 1)
		}
	}
	dims := []evidence.Dimension{wireless.DimensionClients, wireless.DimensionAccessPoints, wireless.DimensionDot1X, wireless.DimensionMAC}
	m.Receipt = ops.Receipt(m.Device, h3c.New(h3c.Options{}), dims, m.Capture, cache.SourceCollected, nil)
	batch := environment.Collection{
		Module: "wireless", ID: "shared-ip", Devices: []environment.Member{m},
		Started: m.Capture.Outputs[0].RecordedAt, Finished: m.Capture.Outputs[len(m.Capture.Outputs)-1].RecordedAt,
	}
	if err := environment.Publish(t.Context(), root, "lab", batch); err != nil {
		t.Fatal(err)
	}
	reg, err := op.NewRegistry(OperationsForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	ctx := (op.Operation{}).WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool {
		return module == "wireless" && d.ID == "ac1"
	})
	follow := func(doc map[string]any, name string) map[string]any {
		t.Helper()
		for _, action := range doc["next_actions"].([]inspect.NextAction) {
			if action.Operation != "wireless."+name {
				continue
			}
			args := actionInput(t, action)
			if args["collection_id"] != batch.ID {
				t.Fatal("follow-up changed the batch")
			}
			t.Logf("follow %s target=%v offset=%v", action.Operation, args["target"], args["offset"])
			return callRead(ctx, t, reg, name, args)
		}
		t.Fatalf("no suggestion for %s", name)
		return nil
	}

	// Direct lookups must retain the conflict on this same batch and grant.
	query := map[string]any{"collection_id": batch.ID, "target": ip}
	direct := callRead(ctx, t, reg, "client.associations", query)["result"].(inspect.Page[inspect.Client])
	diag := callRead(ctx, t, reg, "client.diagnose", query)["result"].(inspect.Page[inspect.Diagnosis])
	if direct.Total != 2 || len(direct.Rows) != 2 || direct.Rows[0].Object.MAC == direct.Rows[1].Object.MAC ||
		!slices.Contains(direct.Gaps, "ambiguous_association") || diag.Total != 2 || len(diag.Rows) != 2 ||
		!slices.Contains(diag.Gaps, "ambiguous_association") || diag.Rows[0].Unique || diag.Rows[1].Unique {
		t.Fatal("fixture did not produce two distinct ambiguous associations")
	}
	t.Logf("direct target=%s total=%d gaps=%v unique=[false,false]", ip, direct.Total, diag.Gaps)

	// Use only generated action arguments for pagination and both drill-downs.
	first := callRead(ctx, t, reg, "client.list", map[string]any{"collection_id": batch.ID, "target": ip, "limit": 1})
	second := follow(first, "client.list")

	for i, doc := range []map[string]any{first, second} {
		list := doc["result"].(inspect.Page[inspect.Client])
		if list.Scope.Target != ip || list.Total != 2 || list.Offset != i || len(list.Rows) != 1 {
			t.Fatalf("unexpected client.list page %d", i)
		}
		assoc := follow(doc, "client.associations")
		diagnosis := follow(assoc, "client.diagnose")
		if !reflect.DeepEqual(assoc["result"], direct) || !reflect.DeepEqual(diagnosis["result"], diag) {
			t.Fatalf("page %d narrowed the IP lookup", i)
		}
		if len(diagnosis["next_actions"].([]inspect.NextAction)) != 0 {
			t.Fatal("ambiguous diagnosis selected an authentication target")
		}
	}
	for _, in := range []map[string]any{
		{"collection_id": batch.ID, "limit": 1},
		{"collection_id": batch.ID, "radio_id": 1, "target": ip},
		{"collection_id": batch.ID, "weak": true, "target": ip},
	} {
		doc := callRead(ctx, t, reg, "client.list", in)
		for _, a := range doc["next_actions"].([]inspect.NextAction) {
			if a.Operation != "wireless.client.list" {
				t.Fatalf("%v changed scope with %+v", in, a)
			}
		}
	}
}

func TestInspectionSelectorFollowup(t *testing.T) {
	lab(t)
	inventory := filepath.Join(os.Getenv("GATEWORK_CONFIG_HOME"), "environments", "inventory.yml")
	f, err := os.OpenFile(inventory, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("  - {id: ac3, mgmt: 192.0.2.3, platform: h3c_wireless, site: west}\n")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}

	for _, flag := range []string{"--select", "--exclude"} {
		t.Run(flag, func(t *testing.T) {
			selector := "site=west"
			if flag == "--exclude" {
				selector = "site=east"
			}
			offset := 0
			for i := range 2 {
				var stdout, stderr bytes.Buffer
				args := []string{"inspect", "controller", "list", "--environment", "lab", flag, selector, "--limit", "1", "--offset", strconv.Itoa(offset), "--json"}
				code := cli.Run(t.Context(), args, cli.Env{Stdout: &stdout, Stderr: &stderr, Stdin: strings.NewReader(""), Environ: os.Environ(), Home: os.Getenv("HOME")})
				var doc struct {
					Result  inspect.Page[inspect.Controller] `json:"result"`
					Actions []inspect.NextAction             `json:"next_actions"`
				}
				if code > 1 || json.Unmarshal(stdout.Bytes(), &doc) != nil || doc.Result.Total != 2 || doc.Result.Offset != i || len(doc.Result.Rows) != 1 {
					t.Fatal(code, doc, stderr.String())
				}
				if len(doc.Actions) != 0 || doc.Result.NextOffset != 1-i {
					t.Fatalf("unrepeatable scope: %+v", doc)
				}
				offset = doc.Result.NextOffset
			}
		})
	}
}

func TestInspectionActionSchema(t *testing.T) {
	req, _ := lab(t)
	for _, bound := range []bool{false, true} {
		t.Run(map[bool]string{true: "managed", false: "personal"}[bound], func(t *testing.T) {
			ctx := t.Context()
			args := map[string]any{"collection_id": req.Ref.ID, "target": "192.0.2.10"}
			var catalog []op.Operation
			if bound {
				catalog = OperationsForEnvironment("lab", t.TempDir())
				ctx = (op.Operation{}).WithDeviceAuthorization(ctx, func(module string, d device.Device) bool { return module == "wireless" && d.ID == "ac1" })
			} else {
				catalog = AssistantOperations()
				args["environment"] = "lab"
			}
			reg, err := op.NewRegistry(catalog)
			if err != nil {
				t.Fatal(err)
			}
			doc := callRead(ctx, t, reg, "client.list", args)
			actions := doc["next_actions"].([]inspect.NextAction)
			if len(actions) != 1 || actions[0].Operation != "wireless.client.associations" || actions[0].Arguments.Target != args["target"] {
				t.Fatal(actions)
			}
			const id = "wireless.client.list"
			for _, tc := range []struct {
				name   string
				change func(map[string]any, map[string]any)
			}{
				{"different operation", func(link, _ map[string]any) { link["operation"] = "wireless.change.plan" }},
				{"extra property", func(link, _ map[string]any) { link["extra"] = true }},
				{"extra argument", func(_, in map[string]any) { in["filter"] = true }},
				{"missing target", func(_, in map[string]any) { delete(in, "target") }},
				{"missing batch", func(_, in map[string]any) { delete(in, "collection_id") }},
				{"wrong scope", func(_, in map[string]any) {
					if bound {
						in["environment"] = "lab"
					} else {
						delete(in, "environment")
					}
				}},
				{"invalid page", func(link, in map[string]any) { link["operation"] = id; in["offset"] = 0 }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					in := actionInput(t, actions[0])
					link := map[string]any{"operation": actions[0].Operation, "arguments": in}
					tc.change(link, in)
					doc["next_actions"] = []map[string]any{link}
					if err := reg.ValidateResult(id, doc); !errors.Is(err, op.ErrResult) {
						t.Fatalf("accepted action %v: %v", link, err)
					}
				})
			}
		})
	}
}

func TestInspectionValidationBeforeStorage(t *testing.T) {
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_DATA_HOME", t.TempDir())
	reg, err := op.NewRegistry(AssistantOperations())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"risk.compare", map[string]any{"before": "one", "after": "one"}},
		{"risk.list", map[string]any{"collection_id": "one", "rule": "wireless.unknown"}},
		{"auth.sessions", map[string]any{"collection_id": "one", "target": "192.0.2.10"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.args["environment"] = "missing"
			if _, err := reg.Call(t.Context(), "wireless."+tc.name, tc.args, nil); !errors.Is(err, op.ErrArguments) {
				t.Fatalf("missing inventory masked invalid input: %v", err)
			}
		})
	}
}

func TestInspectionNativeArgv(t *testing.T) {
	req, _ := lab(t)
	reg, err := op.NewRegistry(AssistantOperations())
	if err != nil {
		t.Fatal(err)
	}
	argsFor := map[string]any{"operation": "ap.list", "device_key": req.DeviceKey, "collection_id": req.Ref.ID, "ap_key": APKey(req.DeviceKey, "AP-1F-01"), "target": "192.0.2.10", "before": req.Ref.ID, "after": "newer"}
	for _, spec := range inspection.Specs() {
		t.Run(spec.Name, func(t *testing.T) {
			item, ok := reg.Lookup("wireless." + spec.Name)
			if !ok {
				t.Fatal(spec.Name)
			}
			args := map[string]any{"environment": "lab", "limit": 1}
			for key := range strings.FieldsSeq(spec.Required) {
				args[key] = argsFor[key]
			}
			if spec.Name == "service.check" {
				args["target"] = "0200-5e20-0011"
			}
			if spec.Name == "client.list" {
				args["radio_id"], args["weak"], args["device_key"] = 1, false, req.DeviceKey
			}
			argv, err := item.CommandLine(args)
			wantRoute := "wireless " + spec.Name
			if strings.Contains(spec.Name, ".") {
				wantRoute = "wireless inspect " + strings.ReplaceAll(spec.Name, ".", " ")
			}
			if err != nil || len(argv) < 5 || !strings.HasPrefix(strings.Join(argv, " "), wantRoute+" ") {
				t.Fatal(argv, err)
			}
			var stdout, stderr bytes.Buffer
			env := cli.Env{Stdout: &stdout, Stderr: &stderr, Stdin: strings.NewReader(""), Environ: os.Environ(), Home: os.Getenv("HOME")}
			code := cli.Run(t.Context(), argv[1:], env)
			var got, want map[string]any
			b, err := json.Marshal(callRead(t.Context(), t, reg, spec.Name, args))
			if code > 1 || err != nil || json.Unmarshal(stdout.Bytes(), &got) != nil || json.Unmarshal(b, &want) != nil {
				t.Fatal(argv, code, err, stdout.String(), stderr.String())
			}
			delete(got, "request_id")
			delete(want, "request_id")
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("rendered command %v diverged from native result", argv)
			}
		})
	}
	var out bytes.Buffer
	env := cli.Env{Stdout: &out, Stderr: &out, Stdin: strings.NewReader(""), Environ: os.Environ(), Home: os.Getenv("HOME")}
	if code := cli.Run(t.Context(), []string{"inspect", "client", "list", "--help"}, env); code != 0 || !strings.Contains(out.String(), "1 至 100") || strings.Contains(out.String(), "0 表示全部") {
		t.Fatal(code, out.String())
	}
}
