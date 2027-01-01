package inspection

import (
	"slices"

	"github.com/gatework/wireless/inspect"
)

// Each page can suggest another page of the same query and at most one
// related read. The same transitions constrain both the wire schema and links.
var relatedRead = map[string]string{
	"redundancy":          "ap.peers",
	"collection.resolve":  "controller.list",
	"assessment.list":     "risk.compare",
	"risk.compare":        "assessment.list",
	"controller.list":     "controller.get",
	"controller.get":      "ap.list",
	"ap.list":             "radio.list",
	"ap.get":              "radio.list",
	"config.aps":          "ap.check",
	"ap.check":            "radio.check",
	"radio.list":          "radio.check",
	"bss.list":            "service.check",
	"client.list":         "client.associations",
	"client.associations": "client.diagnose",
	"client.diagnose":     "auth.sessions",
	"risk.summary":        "risk.list",
	"risk.list":           "ap.get",
}

func (s Spec) actionSchema(bound bool) object {
	var variants []object
	for _, target := range Specs() {
		if target.Name != s.Name && target.Name != relatedRead[s.Name] && !(s.Name == "client.associations" && target.Name == "auth.sessions") {
			continue
		}
		input := target.inputSchema(bound)
		required, _ := input["required"].([]string)
		if !bound {
			required = append(required, "environment")
		}
		if target.Name == s.Name {
			required = append(required, "offset")
			fields, _ := input["properties"].(object)
			offset, _ := fields["offset"].(object)
			offset["minimum"] = 1
		}
		input["required"] = required
		variants = append(variants, object{
			"type": "object", "additionalProperties": false, "required": []string{"operation", "arguments"},
			"properties": object{"operation": object{"type": "string", "const": "wireless." + target.Name}, "arguments": input},
		})
	}
	return object{"type": "array", "maxItems": 2, "items": object{"anyOf": variants}}
}

func (s Spec) links(rt Runtime, q inspect.Query, out result) []inspect.NextAction {
	next := []inspect.NextAction{}
	if rt.LocalScope || !rt.Bound && out.scope.Environment == "" {
		return next
	}
	add := func(name string, query inspect.Query) {
		args := inspect.ActionArguments{Query: query}
		if !rt.Bound {
			args.Environment = out.scope.Environment
		}
		next = append(next, inspect.NextAction{Operation: "wireless." + name, Arguments: args})
	}
	if out.next > 0 {
		page := q
		page.Target, page.Offset = out.scope.Target, out.next
		add(s.Name, page)
	}
	if out.empty && (s.Name == "client.associations" || s.Name == "client.diagnose") {
		target := out.scope.Target
		if _, err := inspect.ExactTarget(target, true); err == nil && target != "" {
			add("auth.sessions", inspect.Query{CollectionID: q.CollectionID, DeviceKey: q.DeviceKey, Target: target})
		}
		return next
	}
	if name := relatedRead[s.Name]; name != "" {
		if query, ok := s.relatedQuery(out); ok {
			add(name, query)
		}
	}
	return next
}

func (s Spec) relatedQuery(out result) (inspect.Query, bool) {
	scope := out.scope
	// Discovery never accepts a different batch or changes the device filter.
	switch s.Name {
	case "collection.resolve":
		return inspect.Query{DeviceKey: scope.DeviceKey}, len(out.gaps) > 0 && !slices.Contains(out.gaps, "roaming_history_required")
	case "risk.compare":
		missing := slices.Contains(out.gaps, "before_assessment_unavailable") ||
			slices.Contains(out.gaps, "after_assessment_unavailable") || slices.Contains(out.gaps, "collection_unavailable")
		return inspect.Query{DeviceKey: scope.DeviceKey}, missing
	case "assessment.list":
		p, ok := out.value.(inspect.Page[inspect.Assessment])
		pair, reason := AssessmentPair(p)
		return pair, ok && reason == ""
	}
	if !out.hasRows {
		return inspect.Query{}, false
	}
	return s.rowQuery(out)
}

func (s Spec) rowQuery(out result) (inspect.Query, bool) {
	scope := out.scope
	q := inspect.Query{CollectionID: scope.CollectionID, DeviceKey: scope.DeviceKey}
	// An explicit IP can implicate multiple MACs, including off-page claims.
	// Carry the original target through diagnosis. The association lookup
	// cannot express AP, radio or signal filters, so do not discard them.
	if s.Name == "client.list" || s.Name == "client.associations" {
		if scope.APKey != "" || scope.RadioID != 0 || scope.WeakBelowDB != 0 {
			return inspect.Query{}, false
		}
		q.Target = scope.Target
		if v, ok := out.single.(inspect.Client); ok && q.Target == "" && len(out.gaps) == 0 {
			q.Target = v.Object.MAC
		}
		return q, q.Target != ""
	}
	// An individual row is a safe destination only when it is the only
	// result across all pages.
	switch v := out.single.(type) {
	case inspect.Redundancy:
		if len(v.Samples) == 0 {
			return inspect.Query{}, false
		}
		obj := v.Samples[0].Object
		q.DeviceKey, q.APKey = obj.DeviceKey, obj.APKey
		return q, inspect.ValidateQuery("ap.peers", q) == nil
	case inspect.Controller:
		q.DeviceKey = v.DeviceKey
		if s.Name == "controller.list" {
			choices := inspect.CollectionChoices([]inspect.Controller{v}, "controller.get", "")
			if len(choices) != 1 || !choices[0].Recommended {
				return inspect.Query{}, false
			}
			q.CollectionID = choices[0].CollectionID
		}
		return q, q.CollectionID != ""
	case inspect.ConfiguredAP:
		q.DeviceKey, q.APKey = v.Object.DeviceKey, v.Object.APKey
		return q, q.APKey != "" && len(out.gaps) == 0
	case inspect.APDeployment:
		q.DeviceKey, q.APKey = v.Object.DeviceKey, v.Object.APKey
		return q, len(out.gaps) == 0 && canCheckRadio(v)
	case inspect.Radio:
		q.DeviceKey, q.APKey, q.RadioID = v.Object.DeviceKey, v.Object.APKey, v.Object.RadioID
		return q, q.APKey != "" && q.RadioID > 0 && len(out.gaps) == 0
	case inspect.BSS:
		q.DeviceKey, q.Target = v.Object.DeviceKey, v.BSSID
		_, err := inspect.ExactTarget(q.Target, true)
		return q, err == nil && len(out.gaps) == 0
	case inspect.AccessPoint:
		q.DeviceKey, q.APKey = v.Object.DeviceKey, v.Object.APKey
		return q, q.APKey != ""
	case inspect.Diagnosis:
		q.DeviceKey, q.Target = v.Association.Object.DeviceKey, v.Association.Object.MAC
		return q, v.Unique && q.Target != ""
	case inspect.RiskGroup:
		q.APKey, q.Rule, q.Severity, q.Confirmation = scope.APKey, v.Rule, v.Severity, v.Confirmation
		return q, true
	case inspect.Finding:
		q.DeviceKey, q.APKey = v.Object.DeviceKey, v.Object.APKey
		return q, q.APKey != "" && q.DeviceKey != ""
	}
	return inspect.Query{}, false
}

func canCheckRadio(v inspect.APDeployment) bool {
	if v.Object.APKey == "" || v.Presence != "both" || v.CAPWAP != "Run" {
		return false
	}
	for _, check := range v.Checks {
		if check.Verdict == "mismatch" {
			return false
		}
	}
	return true
}
