package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/artifact"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/inspect"
)

// AssistantOperations is the personal MCP catalog. The ordinary Go/CLI
// catalog keeps its full local rendering. Stdio has no named sensitive grant.
func AssistantOperations() []op.Operation { return catalog(scope{assistant: true}) }

type sensitiveGrant struct{}

// WithSensitiveRead carries the server's decision for this request only.
// An input option alone never authorizes disclosure.
func WithSensitiveRead(ctx context.Context) context.Context {
	return context.WithValue(ctx, sensitiveGrant{}, true)
}

const findTarget = "IP、网段或完整 MAC"

func describeFind(item *op.Operation, props map[string]any, live bool) {
	item.Description = "跨控制器定位终端与 AP。默认支持 " + findTarget + "。"
	item.Usage = "wireless find <IP|网段|完整 MAC> [flags]"
	if live {
		item.Description = "在线采集，需限定控制器。" + item.Description
		item.Usage += " --live --select <控制器>"
	}
	if target, ok := props["target"].(map[string]any); ok {
		target["description"] = findTarget
	}
	// Permission projection drops this entire property for non-sensitive users.
	if field, ok := props["include_sensitive"].(map[string]any); ok {
		field["description"] = "需 sensitive_read 权限。显式设为 true 后可按账号、AP 名或 MAC 片段查询，并允许返回账号、SSID 和 AP 名。"
	}
}

func restrictAssistant(item *op.Operation, id string, bound bool) {
	// Replay providers already use separate, narrow wire types. Handoffs never
	// invoke a device or return the reviewed plan's command text.
	if item.Effect == "operator_cli" {
		return
	}
	base := strings.TrimSuffix(id, ".live")
	props, _ := item.InputSchema["properties"].(map[string]any)
	if bound {
		props["include_sensitive"] = map[string]any{"type": "boolean", "description": "需 sensitive_read 权限，允许返回账号、SSID 和 AP 名。"}
	} else {
		delete(props, "user")
		delete(props, "ssid")
		if base == "change.plan" {
			delete(props, "file")
			item.InputSchema["anyOf"] = stationInputs(false)
		}
	}
	if base == "find" {
		describeFind(item, props, strings.HasSuffix(id, ".live"))
	}
	projectResult(item, bound)
	if strings.HasSuffix(id, ".live") {
		requireLiveScope(item, props)
	}
	invoke := item.Invoke
	item.Invoke = func(ctx context.Context, in map[string]any) (map[string]any, error) {
		args := maps.Clone(in)
		allowed, _ := ctx.Value(sensitiveGrant{}).(bool)
		sensitive := bound && allowed && args["include_sensitive"] == true
		if value, present := args["include_sensitive"]; present {
			if !bound || value != false && !sensitive {
				return nil, op.ErrDenied
			}
			delete(args, "include_sensitive")
		}
		if !sensitive && privateSelector(base, args) {
			doc := invalid(id)
			if base == "find" && args["target"] != nil {
				doc["issues"] = []any{map[string]string{
					"code": "invalid_arguments", "field": "target", "reason": "invalid_value", "expected": findTarget,
				}}
			}
			return doc, nil
		}
		doc, err := invoke(ctx, args)
		if err != nil || doc == nil {
			return doc, err
		}
		exported := base == "collect" && in["export"] == true && doc["artifacts"] != nil
		return projectResponse(doc, sensitive, exported)
	}
}

// RestrictResultSchema narrows the advertised result for a caller without
// sensitive_read. Pass an independent descriptor from Registry.Operations.
// The invocation still requires an explicit per-request sensitive grant.
func RestrictResultSchema(item *op.Operation) {
	props, _ := item.InputSchema["properties"].(map[string]any)
	if strings.HasPrefix(item.ID, "wireless.") && props["include_sensitive"] != nil {
		projectResult(item, false)
	}
}

func projectResult(item *op.Operation, sensitive bool) {
	envelope, _ := item.OutputSchema["properties"].(map[string]any)
	shape, _ := envelope["result"].(map[string]any)
	projectSchema(shape, sensitive, item.ID == "wireless.collect")
	if defs, ok := item.OutputSchema["$defs"].(map[string]any); ok {
		for _, value := range defs {
			decl, _ := value.(map[string]any)
			projectSchema(decl, sensitive, false)
		}
	}
}

// A station identifier narrows the query, not the set of controllers.
// Require a nonempty inventory selection before any assistant live read.
func requireLiveScope(item *op.Operation, props map[string]any) {
	required, _ := item.InputSchema["required"].([]string)
	item.InputSchema["required"] = append(slices.Clone(required), "select")
	selection, _ := props["select"].(map[string]any)
	selection["minItems"] = 1
	selection["items"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 4096, "pattern": `\S`}
	validate := op.InputValidator(item.InputSchema)
	invoke := item.Invoke
	item.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
		if err := validate(args); err != nil {
			return nil, err
		}
		return invoke(ctx, args)
	}
}

func projectResponse(doc map[string]any, sensitive, exported bool) (map[string]any, error) {
	for _, key := range []string{"result", "evidence", "issues", "next_actions"} {
		if doc[key] == nil {
			continue
		}
		value, err := projectJSON(doc[key], sensitive)
		if err != nil {
			return nil, op.ErrResult
		}
		if exported && key == "result" {
			// finish has replaced the staging directory with a published reference.
			report, _ := doc[key].(map[string]any)
			path, _ := report["path"].(string)
			projected, ok := value.(map[string]any)
			if !ok || !artifact.ValidRef(path) {
				return nil, op.ErrResult
			}
			projected["path"] = path
		}
		doc[key] = value
	}
	return doc, nil
}

func privateSelector(id string, args map[string]any) bool {
	if args["user"] != nil || args["ssid"] != nil || id == "change.plan" && args["file"] != nil {
		return true
	}
	switch id {
	case "lookup", "find", "client", "roam", "ap", "change.plan", "timeline":
		textual := func(value any) bool {
			name, ok := value.(string)
			if !ok {
				return false
			}
			if id == "ap" {
				_, err := inspect.ExactTarget(name, false)
				return err != nil
			}
			q, err := wireless.ParseQuery(name)
			return err != nil || q.Textual()
		}
		if textual(args["target"]) {
			return true
		}
		switch values := args["targets"].(type) {
		case []any:
			return slices.ContainsFunc(values, textual)
		case []string:
			for _, name := range values {
				if textual(name) {
					return true
				}
			}
		}
	}
	return false
}

// Only reviewed scalar strings cross the boundary. Numeric measurements,
// booleans and typed children keep their wire types. In particular, free
// text, vendor extensions, command strings and caller file paths are never
// promoted when a new field is added to a CLI type.
func visibleString(key string, sensitive bool) bool {
	switch key {
	case "name", "ap_name", "ssid", "username", "domain", "ap", "group", "ap_group", "aps":
		return sensitive
	case "refresh_dimensions", "attempt_at", "attempt_id", "requested_dimensions", "max_age", "scope", "publication", "export_status", "sightings_status", "access", "access_method", "action", "address", "akm", "answered", "ap_key", "association", "association_at", "at", "attempt", "authenticator",
		"band", "bandwidth", "basis", "before", "bssid", "cache_dir_source", "candidate_controllers",
		"category", "cause", "channel_usage_status", "close_failure", "code", "codes", "collection_id",
		"collections", "confidence", "configuration_at", "configuration_digest", "config_dir_source", "controller", "controllers", "created_at", "ctrl",
		"data_root_source", "device", "device_id", "device_key", "device_time", "dimension", "end",
		"environment", "environment_source", "execution_id", "failure", "field", "finished_at", "first",
		"gap", "group_by", "host", "id", "identity", "initial", "integrity", "inventory_source", "ip", "ipv4",
		"ipv4_state", "ipv6", "ipv6_state", "issues", "job", "journal_days", "kind", "last", "last_attempt",
		"last_run", "last_success", "latest", "level", "mac", "macs", "method", "mgmt", "missing",
		"missing_controllers", "missing_dimensions", "mode", "module", "new_mac", "next", "next_action",
		"observation_id", "observed_at", "old_mac", "oldest", "online_since", "operation", "oui", "path_ref",
		"pattern", "plan", "plan_digest", "plan_id", "platform", "previous_execution_id", "procedure_digest", "published_at",
		"reason", "reasons", "recorded_at", "reported_by", "requires", "retry_after", "rule",
		"save_procedure", "session_status", "severity", "sha256", "skipped", "snapshot",
		"snapshots_dir_source", "source", "source_digest", "stage", "stale", "static_list", "start", "started", "started_at",
		"state", "status", "step", "stopped", "storage_failure", "t", "time", "timeout", "tool_dir_source",
		"transition", "unknown", "unknown_online", "usage_status", "window_start":
		return true
	}
	return false
}

func privateField(key string) bool {
	switch key {
	case "acl", "actor", "actual", "arguments", "authentication", "cache_dir", "chain", "cli", "command",
		"config", "configuration", "credentials_configured", "description", "destination", "detail",
		"domains", "expected", "extra", "fields", "http", "inputs", "key", "labels", "message", "models",
		"path", "portal_servers", "radius", "raw", "readback", "readbacks", "references", "remediation",
		"rollback", "route", "serial", "settings", "subject", "summary_text", "template", "templates",
		"ticket", "title", "transcript", "user_profile", "verify":
		return true
	}
	return false
}

// Strip unavailable fields from discovery too. Databases, Go callers and CLI
// renderers keep their original types. Only this new descriptor is mutated.
func projectSchema(node map[string]any, sensitive, export bool) {
	if node == nil {
		return
	}
	projectProperties(node, sensitive, export)
	for _, key := range []string{"items", "additionalProperties"} {
		child, _ := node[key].(map[string]any)
		projectSchema(child, sensitive, false)
	}
	for _, key := range []string{"anyOf", "oneOf", "allOf"} {
		alternatives, _ := node[key].([]any)
		for _, v := range alternatives {
			child, _ := v.(map[string]any)
			projectSchema(child, sensitive, export)
		}
	}
	if defs, ok := node["$defs"].(map[string]any); ok {
		for _, v := range defs {
			child, _ := v.(map[string]any)
			projectSchema(child, sensitive, false)
		}
	}
}

func projectProperties(node map[string]any, sensitive, export bool) {
	if props, ok := node["properties"].(map[string]any); ok {
		for k, v := range props {
			f, _ := v.(map[string]any)
			items, _ := f["items"].(map[string]any)
			if k == "configuration_sources" || export && k == "path" || stationExpectation(k, props) {
				continue
			}
			text := f["type"] == "string" || items["type"] == "string"
			if privateField(k) || text && !visibleString(k, sensitive) {
				delete(props, k)
				continue
			}
			projectSchema(f, sensitive, false)
		}
		// The restricted projection may omit protected attributes even for an
		// authorized caller when include_sensitive is not requested.
		if required, ok := node["required"].([]any); ok {
			node["required"] = slices.DeleteFunc(required, func(k any) bool {
				name, _ := k.(string)
				f, _ := props[name].(map[string]any)
				return f == nil || f["type"] == "string" && !visibleString(name, false) || name == "aps"
			})
		}
	}
}

func projectJSON(value any, sensitive bool) (any, error) {
	raw, ok := value.(json.RawMessage)
	if !ok {
		b, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return nil, err
	}
	filterJSON(tree, "", sensitive)
	return tree, nil
}

func filterJSON(value any, parent string, sensitive bool) {
	switch v := value.(type) {
	case []any:
		// A receipt's dimensions are a list of records. The map in a
		// collection summary has different keys and a different contract.
		for _, item := range v {
			filterJSON(item, "", sensitive)
		}
	case map[string]any:
		for k, child := range v {
			if parent == "dimensions" {
				projectDimensions(child, sensitive)
				continue
			}
			if closedMapValue(parent, child) || stationExpectation(k, v) {
				continue
			}
			if !visibleValue(k, child, sensitive) {
				delete(v, k)
				continue
			}
			filterJSON(child, k, sensitive)
		}
	}
}

// The first two map levels are keyed by controller ID and dimension.
// Neither is a field name, even when the controller is named "command".
func projectDimensions(value any, sensitive bool) {
	rows, _ := value.(map[string]any)
	for _, row := range rows {
		filterJSON(row, "", sensitive)
	}
}

func visibleValue(key string, value any, sensitive bool) bool {
	if privateField(key) || discardEmptyStrings(key, value, sensitive) {
		return false
	}
	switch v := value.(type) {
	case string:
		return key != "unknown" && visibleString(key, sensitive)
	case []any:
		return visibleString(key, sensitive) || !slices.ContainsFunc(v, func(x any) bool { _, ok := x.(string); return ok })
	}
	return true
}

// These fields are generated from closed domain types. Never bypass
// projection for nested structures that share the same property name.
func closedMapValue(parent string, value any) bool {
	switch parent {
	case "coverage", "save_procedures", "recorded_at", "configuration_sources":
		_, ok := value.(string)
		return ok
	case "entries", "absent":
		rows, ok := value.([]any)
		return ok && !slices.ContainsFunc(rows, func(row any) bool { _, valid := row.(string); return !valid })
	}
	return false
}

// Only a station impact row has a closed expected-effect enum. An
// assessment's expected field may contain free text.
func stationExpectation(key string, fields map[string]any) bool {
	return key == "expected" && fields["step"] != nil && fields["association"] != nil
}

// An empty command list on a preflight failure has no scalar elements
// from which to infer its type. Omit it just like a populated command list.
func discardEmptyStrings(key string, value any, sensitive bool) bool {
	if key != "commands" && (key != "aps" || sensitive) {
		return false
	}
	items, ok := value.([]any)
	return value == nil || ok && len(items) == 0
}
