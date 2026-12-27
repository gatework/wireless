package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless/internal/inspection"
)

func (a *app) inspectCommand() *cobra.Command {
	root := &cobra.Command{Use: "inspect", Short: shortInspect, Example: inspectExamples}
	groups := map[string]*cobra.Command{}
	for _, spec := range inspection.Specs() {
		name, _, _ := strings.Cut(spec.Name, ".")
		group := groups[name]
		if group == nil {
			group = &cobra.Command{Use: name, Short: inspectGroups[name]}
			groups[name] = group
			root.AddCommand(group)
		}
		cmd := spec.Command()
		cmd.RunE = func(cmd *cobra.Command, _ []string) error { return a.inspect(cmd, spec) }
		group.AddCommand(cmd)
	}
	return root
}

func (a *app) inspect(cmd *cobra.Command, spec inspection.Spec) error {
	for _, flag := range []string{"snapshot", "live", "env-file", "cache-dir"} {
		if cmd.Flags().Changed(flag) {
			return fmt.Errorf("%w: inspect --%s", ncli.ErrUsage, flag)
		}
	}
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
		switch spec.Field(field)["type"] {
		case "integer":
			args[field], err = cmd.Flags().GetInt(name)
		case "boolean":
			args[field], err = cmd.Flags().GetBool(name)
		default:
			args[field], err = cmd.Flags().GetString(name)
		}
		if err != nil {
			return err
		}
	}
	// Replaying a CLI-only selector or settings override through the public
	// action contract could silently widen scope. Keep next_offset instead.
	runtime := inspection.Runtime{LocalScope: !a.selector.Empty() || a.configPath != "" || a.noSettings,
		Environ: a.env.Environ, Home: a.env.Home, Settings: a.configPath, NoSettings: a.noSettings,
		Environment: a.env.OperatorEnvironment, Bound: a.env.OperatorEnvironment != ""}
	item := spec.Operation(runtime)
	reg, err := op.NewRegistry([]op.Operation{item})
	if err != nil {
		return err
	}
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
	doc, err := reg.Call(ctx, item.ID, args, nil)
	if errors.Is(err, op.ErrArguments) {
		return fmt.Errorf("%w: %s", ncli.ErrUsage, item.ID)
	}
	if err != nil {
		return err
	}
	if a.json {
		err = term.WriteOutcome(a.env.Stdout, doc)
	} else {
		enc := json.NewEncoder(a.env.Stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(doc)
	}
	if err == nil && doc["status"] == "partial" {
		return errIncomplete
	}
	return err
}
