package cli

import (
	"cmp"
	"context"
	"fmt"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless/inspect"
)

// Standalone shortcuts can stop before the requested read runs. Preserve
// its identity and null result, and keep discovery metadata separate. Linked
// callers use the operation registry and never receive local shell commands.
type inspectionAdvice struct {
	environment string
	field       string
	reason      string
	page        any
	steps       []inspectionStep
}

type inspectionStep struct {
	text string
	args []string
}

func (g *inspectionAdvice) explain(format string, args ...any) {
	g.steps = append(g.steps, inspectionStep{text: fmt.Sprintf(format, args...)})
}

func (g *inspectionAdvice) read(label string, args ...string) {
	g.steps = append(g.steps, inspectionStep{text: label, args: args})
}

func (a *app) inspectionStopped(ctx context.Context, name string, g inspectionAdvice) error {
	actions := []map[string]any{}
	for _, step := range g.steps {
		if len(step.args) == 0 {
			if !a.json {
				a.printf("%s", step.text)
			}
			continue
		}
		args := step.args
		if a.json {
			args = append(args, "--json")
		}
		command := a.commandIn(cmp.Or(g.environment, a.environment), a.controllers, args...)
		if a.json {
			actions = append(actions, map[string]any{"command": command, "effect": "read"})
		} else {
			a.printf(step.text, command)
		}
	}
	if !a.json {
		return errIncomplete
	}
	evidence := []any{}
	if g.page != nil {
		evidence = append(evidence, g.page)
	}
	issues := []map[string]any{{"code": "insufficient_evidence", "exit_code": ExitIncomplete, "field": g.field, "reason": g.reason}}
	doc := term.OperationDocument("", term.RequestID(ctx), map[string]any{
		"schema": resultSchema(name), "generated": a.env.Now().UTC(), "status": "failed",
		"result": nil, "evidence": evidence, "issues": issues, "next_actions": actions,
	})
	if err := term.WriteOutcome(a.env.Stdout, doc); err != nil {
		return err
	}
	return errIncomplete
}

// A missing discovery page has no proof of an empty inventory. Relay the
// registry's safe issue code and keep the original device on the follow-up.
func (a *app) discoveryUnavailable(ctx context.Context, v inspectionView, doc map[string]any, field string) error {
	issues, _ := doc["issues"].([]map[string]any)
	env, _ := v.args["environment"].(string)
	g := inspectionAdvice{environment: env, field: field}
	for _, issue := range issues {
		if code, _ := issue["code"].(string); code != "" {
			g.reason = cmp.Or(g.reason, code)
			g.explain(msgSavedGaps, inspectionReason(code))
		}
	}
	if g.reason == "" {
		return op.ErrResult
	}
	key, _ := v.args["device_key"].(string)
	if v.spec.Name == "risk.compare" {
		g.read(msgHistoryNext, savedDevice([]string{"inspect", "assessment", "list"}, inspect.Scope{DeviceKey: key})...)
	} else {
		g.read(msgBatchGuide, savedDevice([]string{"inspect", "controller", "list"}, inspect.Scope{DeviceKey: key})...)
	}
	return a.inspectionStopped(ctx, v.spec.Name, g)
}
