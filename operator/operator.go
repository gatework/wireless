// Package operator exposes the wireless operator tasks to linked clients.
package operator

import (
	"cmp"
	"context"
	"io"
	"maps"
	"slices"
	"strings"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/wireless"
	domain "github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/internal/inspection"
)

// Operations exposes the suite's request-selected Wireless environment.
func Operations() []op.Operation { return catalog(scope{}) }

// OperationsForEnvironment pins the service catalog to one environment and artifact root.
func OperationsForEnvironment(environment, artifactRoot string) []op.Operation {
	return catalog(scope{environment: environment, artifacts: artifactRoot, bound: true})
}

type scope struct {
	environment, artifacts string
	bound                  bool
	assistant              bool
}

func routes() []op.Route {
	routes := []op.Route{
		{Path: "collect", Effect: "collect", Flags: "all dimension parallel max-age"},
		{Path: "collect", Action: "preview", Effect: "read", Flags: "all dimension parallel max-age", Fixed: []string{"--dry-run"}},
		{Path: "health", Action: "collect", Effect: "collect", Flags: "all fail-on max-age", Fixed: []string{"--collect"}},
		{Path: "timeline", Operands: "target", Effect: "read", Flags: "since include-absent"},
		{Path: "trend", Effect: "read", Flags: "group-by since top"},
		{Path: "status", Effect: "read", Flags: "snapshot"},
		{Path: "watch", Effect: "watch", Flags: "all dimension parallel interval rounds"},
		{Path: "cache.refresh", Effect: "collect", Flags: "all dimension parallel"},
		{Path: "cache.status", Effect: "read"},
		{Path: "cache.import", Effect: "collect"},
		{Path: "cache.import", Action: "preview", Effect: "read", Fixed: []string{"--dry-run"}},
		{Path: "cache.prune", Effect: "operator_cli"},
		{Path: "snapshot.list", Effect: "read"},
		{Path: "snapshot.show", Effect: "read", Operands: "target"},
		{Path: "change", Action: "plan", Effect: "plan", Flags: "snapshot action all save ticket", Required: "action", Fixed: []string{"--offline"}},
		{Path: "change", Action: "show", Effect: "read"},
		{Path: "change", Action: "verify", Effect: "verify"},
		{Path: "change", Action: "apply", Effect: "operator_cli"},
		{Path: "settings.show", Effect: "read"},
		{Path: "settings.validate", Effect: "read"},
		{Path: "settings.import", Action: "preview", Effect: "read", Flags: "replace", Fixed: []string{"--dry-run"}},
		{Path: "settings.import", Effect: "operator_cli"},
	}
	for _, q := range []op.Route{
		{Action: "lookup", Operands: "target"},
		{Path: "find", Operands: "target"},
		{Path: "client", Operands: "target", Flags: "since"},
		{Path: "ap", Flags: "weak limit state abnormal"},
		{Path: "auth", Flags: "method user ssid vlan"},
		{Path: "conflicts", Flags: "ip days"},
		{Path: "rf", Flags: "band top"},
		{Path: "roam", Flags: "since top"},
		{Path: "summary"},
		{Path: "health", Flags: "fail-on"},
		{Path: "block.list"},
	} {
		read := q
		read.Effect, read.Flags = "read", q.Flags+" snapshot"
		live := q
		live.Action, live.Effect, live.Fixed = strings.TrimPrefix(q.Action+".live", "."), "collect", []string{"--live"}
		routes = append(routes, read, live)
	}
	return routes
}

type invocationKey struct{}

func catalog(s scope) []op.Operation {
	declared := routes()
	items := op.Catalog(domain.OperatorCommands(), func(ctx context.Context, args []string, out, errOut io.Writer) int {
		call, ok := ctx.Value(invocationKey{}).(*invocation)
		if !ok {
			return domain.ExitError
		}
		return call.run(ctx, args, out, errOut)
	}, declared)
	for i := range items {
		configure(&items[i], s)
		if s.bound || s.assistant {
			restrictAssistant(&items[i], strings.TrimPrefix(items[i].ID, "wireless."), s.bound)
		}
	}
	items = append(items, replay.Operations(items, "wireless", s.environment, s.bound)...)
	items = append(items, modelOperation(s), reprojectOperation(s))
	for i := range items {
		version := domain.ResultVersion(strings.TrimPrefix(items[i].ID, "wireless."))
		if items[i].Effect == "operator_cli" {
			version = 1
		} // The result is a handoff, not an execution receipt.
		items[i] = items[i].WithResultVersions(version)
	}
	for _, spec := range inspection.Specs() {
		items = append(items, spec.Operation(inspection.Runtime{Bound: s.bound, Environment: s.environment}))
	}
	read := ReadPatrol
	if s.bound {
		read = func(ctx context.Context, q patrol.Query) (patrol.Report, error) {
			if op.DeviceAuthorization(ctx) == nil {
				return patrol.Report{}, op.ErrDenied
			}
			return ReadPatrol(ctx, q)
		}
	}
	bound := ""
	if s.bound {
		bound = cmp.Or(s.environment, "default")
	}
	items = patrol.BindWithReview(items, "wireless", read, bound)
	if s.bound {
		return managedAccess(items)
	}
	return items
}

func configure(item *op.Operation, s scope) {
	id := strings.TrimPrefix(item.ID, "wireless.")
	item.OutputSchema = domain.OperationSchema(id, item.Effect)
	fields, _ := item.InputSchema["properties"].(map[string]any)
	if item.Effect == "operator_cli" {
		handoff(item, id, s, fields)
		return
	}
	if s.bound {
		delete(fields, "environment")
	}
	if s.bound && (strings.HasPrefix(id, "settings.") || strings.HasPrefix(id, "snapshot.") || id == "change.show" || id == "change.verify") {
		delete(fields, "select")
		delete(fields, "exclude")
	}
	if s.bound && (id == "collect" || id == "watch") {
		*item = item.WithAddressSelection()
	}
	declare(item, id, fields, s)
	invoke := item.Invoke
	item.Invoke = func(ctx context.Context, input map[string]any) (map[string]any, error) {
		args := maps.Clone(input)
		if args == nil {
			args = map[string]any{}
		}
		for k := range args {
			if _, ok := fields[k]; !ok {
				return invalid(id), nil
			}
		}
		call, err := s.invocation(ctx, args)
		if err != nil {
			return invalid(id), ctx.Err()
		}
		defer call.files.Close()
		if err := call.prepare(ctx, id, args); err != nil {
			return invalid(id), ctx.Err()
		}
		doc, err := invoke(context.WithValue(ctx, invocationKey{}, call), args)
		if err != nil {
			return nil, err
		}
		return call.finish(ctx, doc)
	}
}

func stationInputs(files bool) []any {
	names := []string{"target", "targets"}
	if files {
		names = append(names, "file")
	}
	var choices []any
	for _, name := range names {
		choices = append(choices, map[string]any{"required": []string{name}})
	}
	return choices
}

func declare(item *op.Operation, id string, fields map[string]any, s scope) {
	if field, ok := fields["state"].(map[string]any); ok && (id == "ap" || id == "ap.live") {
		field["enum"] = []string{"idle", "run"}
	}
	if dim, ok := fields["dimension"].(map[string]any); ok {
		var values []string
		for _, d := range wireless.Dimensions() {
			values = append(values, string(d))
		}
		dim["items"] = map[string]any{"type": "string", "enum": values}
	}
	switch id {
	case "collect", "cache.refresh", "watch", "health.collect":
		item.InputSchema["oneOf"] = []any{
			map[string]any{"required": []string{"select"}},
			map[string]any{"required": []string{"all"}, "properties": map[string]any{"all": map[string]any{"const": true}}},
		}
	}
	switch id {
	case "settings.validate", "settings.import.preview", "cache.import", "cache.import.preview", "change.plan":
		fields["file"] = map[string]any{"type": "string", "minLength": 1, "description": "所选环境工件目录下的相对路径"}
		if id == "cache.import" || id == "cache.import.preview" || id == "settings.import.preview" {
			item.InputSchema["required"] = []string{"file"}
		}
	}
	switch id {
	case "ap", "ap.live", "roam", "roam.live":
		fields["target"] = map[string]any{"type": "string", "minLength": 1}
	case "change.plan":
		target := map[string]any{
			"type": "string", "minLength": 1, "maxLength": 4096, "pattern": `^[^\-\x00\r\n][^\x00\r\n]*$`,
			"not": map[string]any{"pattern": `^\s*$`},
		}
		fields["target"] = target
		fields["targets"] = map[string]any{"type": "array", "minItems": 1, "maxItems": 500, "items": maps.Clone(target)}
		fields["ticket"] = map[string]any{
			"type": "string", "minLength": 1, "maxLength": 128,
			"pattern":     `^[^\s\x00\r\n]([^\x00\r\n]*[^\s\x00\r\n])?$`,
			"description": "变更工单编号，UTF-8 最多 128 字节，首尾不可有空白字符。",
		}
		action, _ := fields["action"].(map[string]any)
		action["enum"] = []string{"kick", "block", "unblock"}
		item.InputSchema["anyOf"] = stationInputs(true)
		item.InputSchema["not"] = map[string]any{
			"required": []string{"save"}, "properties": map[string]any{"action": map[string]any{"const": "kick"}},
		}
		item.InputSchema["if"] = map[string]any{"required": []string{"target"}}
		item.InputSchema["then"] = map[string]any{"properties": map[string]any{"targets": map[string]any{"maxItems": 499}}}
	case "change.verify":
		ref, _ := fields["reference"].(map[string]any)
		ref["pattern"] = "^[a-f0-9]{32}$"
	case "collect":
		fields["export"] = map[string]any{"type": "boolean", "description": "导出可复用作 cache import 输入的运行回显目录"}
	case "watch":
		{
			rounds, _ := fields["rounds"].(map[string]any)
			rounds["minimum"], rounds["default"] = 1, 1
			item.Description = "在本次请求内完成有限轮次的终端采样，默认一轮，间隔至少 30s。"
		}
	}
	if id == "collect.preview" || id == "settings.import.preview" || id == "cache.import.preview" {
		item.Description = "仅预览：" + item.Description
	}
	if strings.HasSuffix(id, ".live") {
		item.Description = "在线采集：" + item.Description
	}
}

const fileReferencePattern = `^[^./\\\x00\r\n][^/\\\x00\r\n]*(/[^./\\\x00\r\n][^/\\\x00\r\n]*)*$`

func handoff(item *op.Operation, id string, s scope, fields map[string]any) {
	switch id {
	case "change.apply":
		fields["reference"] = map[string]any{"type": "string", "pattern": "^[a-f0-9]{64}$", "x-gatework-cli-placeholder": "PLAN_ID"}
		item.Route = []string{"wireless", "change", "--apply", "PLAN_ID", "--confirm", "PLAN_ID"}
		// Older stdio callers may request a generic CLI handoff.
		if s.bound {
			item.InputSchema["required"] = []string{"reference"}
		}
	case "settings.import":
		fields["file"] = map[string]any{"type": "string", "pattern": fileReferencePattern, "x-gatework-cli-placeholder": "FILE"}
		fields["replace"] = map[string]any{"type": "boolean", "x-gatework-cli-flag": "replace"}
		if s.bound {
			item.InputSchema["required"] = []string{"file"}
		}
		item.Route = []string{"wireless", "settings", "import"}
	}
	if !s.bound && id == "settings.import" {
		fields["environment"] = map[string]any{"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$", "x-gatework-cli-flag": "environment"}
	}
	if s.bound {
		item.Route = append(slices.Clone(item.Route), "--environment", cmp.Or(s.environment, "default"))
	}
	if id == "settings.import" {
		item.Route = append(item.Route, "--", "FILE")
	}
	item.Usage = strings.Join(item.Route, " ")
	task := *item
	item.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if s.bound || len(args) > 0 {
			if _, err := task.CommandLine(args); err != nil {
				return invalid(id), ctx.Err()
			}
		}
		return op.HandoffWithArguments(task, args), nil
	}
}

func invalid(id string) map[string]any {
	return map[string]any{"schema": resultErrorSchema(id), "status": "invalid", "result": nil, "evidence": []any{}, "issues": []any{map[string]string{"code": "invalid_arguments"}}, "next_actions": []any{}}
}

// ReadPatrol provides the same offline view for the suite and the module.
func ReadPatrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	return inspection.Patrol(ctx, q)
}
