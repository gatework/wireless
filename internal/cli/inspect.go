package cli

import (
	"errors"
	"maps"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/inspection"
)

// These are discovery annotations and CLI checks. The operation registry
// independently authorizes every requested device.
func offlineInspection(cmd *cobra.Command) {
	ncli.ExcludeInheritedFlags(cmd, "snapshot", "live", "env-file", "cache-dir")
	ncli.SetCommandScope(cmd, "offline_read", "environment")
}

func (a *app) inspectCommand() *cobra.Command {
	root := &cobra.Command{Use: "inspect", Short: shortInspect, Example: inspectExamples}
	offlineInspection(root)
	groups := map[string]*cobra.Command{}
	for _, spec := range inspection.Specs() {
		if !strings.Contains(spec.Name, ".") {
			continue
		}
		name, _, _ := strings.Cut(spec.Name, ".")
		group := groups[name]
		if group == nil {
			group = &cobra.Command{Use: name, Short: inspectGroups[name]}
			groups[name] = group
			root.AddCommand(group)
		}
		cmd := spec.Command()
		ncli.SetCommandScope(cmd, "offline_read", "environment")
		if !a.env.linked && a.env.OperatorEnvironment == "" {
			a.inspectGuidance(cmd, spec)
			a.inspectHelp(cmd)
		}
		cmd.RunE = func(cmd *cobra.Command, _ []string) error { return a.inspect(cmd, spec) }
		group.AddCommand(cmd)
	}
	return root
}

func (a *app) inspect(cmd *cobra.Command, spec inspection.Spec) error {
	args, err := a.inspectionArguments(cmd, spec)
	if err != nil {
		return err
	}
	// Replaying a CLI-only selector or settings override through the public
	// action contract could silently widen scope. Keep next_offset instead.
	runtime := inspection.Runtime{LocalScope: !a.selector.Empty() || a.configPath != "" || a.noSettings,
		Environ: a.env.Environ, Home: a.env.Home, Settings: a.configPath, NoSettings: a.noSettings,
		Environment: a.env.OperatorEnvironment, Bound: a.env.OperatorEnvironment != ""}
	item := spec.Operation(runtime)
	ctx := cmd.Context()
	if !a.selector.Empty() {
		old := op.DeviceAuthorization(ctx)
		if runtime.Bound && old == nil {
			return op.ErrDenied
		}
		ctx = item.WithDeviceAuthorization(ctx, func(module string, d device.Device) bool {
			return a.selector.Match(d) && (old == nil || old(module, d))
		})
	}
	view := inspectionView{spec: spec, args: args}
	if !a.env.linked && !runtime.Bound && strings.Contains(spec.Name, ".") {
		// Validate provided values before projecting them into a local
		// follow-up. Only the missing identifiers can be filled by discovery.
		supplied := maps.Clone(item.InputSchema)
		delete(supplied, "required")
		if err := op.InputValidator(supplied)(args); err != nil {
			return a.inspectionArgumentError(cmd, err)
		}
		view.auto = cmd.Flags().Lookup("collection-id") != nil && !cmd.Flags().Changed("collection-id")
		if view.auto {
			ctx = inspect.WithCollectionGuard(ctx)
		}
		if err := a.resolveInspection(ctx, cmd, runtime, &view); err != nil {
			if errors.Is(err, op.ErrArguments) {
				return a.inspectionArgumentError(cmd, err)
			}
			return err
		}
		if spec.Name == "risk.compare" && args["before"] == nil && args["after"] == nil {
			if err := a.resolveComparison(ctx, runtime, view); err != nil {
				return err
			}
			view.auto = true
		}
	}
	reg, err := op.NewRegistry([]op.Operation{item})
	if err != nil {
		return err
	}
	doc, err := reg.Call(ctx, item.ID, args, nil)
	if errors.Is(err, op.ErrArguments) {
		return a.inspectionArgumentError(cmd, err)
	}
	if err != nil {
		return err
	}
	return a.showInspection(view, doc)
}

func (a *app) inspectionArguments(cmd *cobra.Command, spec inspection.Spec) (map[string]any, error) {
	args := map[string]any{}
	if a.environment != "" {
		args["environment"] = a.environment
	}
	for _, field := range spec.Fields() {
		name := strings.ReplaceAll(field, "_", "-")
		if !cmd.Flags().Changed(name) {
			continue
		}
		var err error
		attr := spec.Field(field)
		switch attr["type"] {
		case "integer":
			value, err := cmd.Flags().GetInt(name)
			minimum, hasMin := attr["minimum"].(int)
			maximum, hasMax := attr["maximum"].(int)
			if err != nil || hasMin && value < minimum || hasMax && value > maximum {
				return nil, a.inspectionFlagError(cmd, name)
			}
			args[field] = value
		case "boolean":
			args[field], err = cmd.Flags().GetBool(name)
		default:
			args[field], err = cmd.Flags().GetString(name)
		}
		if err != nil {
			return nil, err
		}
	}
	return args, nil
}

type inspectionView struct {
	spec inspection.Spec
	args map[string]any
	auto bool
	ap   string
}

func (a *app) showInspection(v inspectionView, doc map[string]any) error {
	name := v.spec.Name
	var err error
	switch {
	case a.json:
		err = term.WriteOutcome(a.env.Stdout, doc)
	case name == "assessment.list" || name == "risk.compare":
		if v.auto && doc["result"] != nil {
			a.printf(msgCompareAuto)
		}
		err = a.renderSavedInspection(doc)
		if err == nil && name == "assessment.list" && doc["result"] == nil {
			key, _ := v.args["device_key"].(string)
			a.printf(msgHistoryNext, a.nextCommand(savedDevice([]string{"coverage"}, inspect.Scope{DeviceKey: key})...))
		}
	case doc["result"] == nil:
		if err := a.renderInspectionIssues(doc); err != nil {
			return err
		}
		if name == "controller.list" {
			a.printf(msgBatchNone)
			if v.args["device_key"] == nil {
				a.printf(msgBatchStatus, a.nextCommand("status"))
			}
		} else {
			key, _ := v.args["device_key"].(string)
			a.batchHint(key)
		}
	default:
		err = a.renderInventory(v, doc)
	}
	if err == nil && doc["status"] == "partial" {
		return errIncomplete
	}
	return err
}

func (a *app) renderInspectionIssues(doc map[string]any) error {
	issues, _ := doc["issues"].([]map[string]any)
	if len(issues) == 0 {
		return op.ErrResult
	}
	for _, issue := range issues {
		code, _ := issue["code"].(string)
		a.printf(msgSavedGaps, comparisonReason(code))
	}
	return nil
}
