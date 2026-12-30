package inspection

import (
	"cmp"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	op "github.com/gatework/netops/v2/operator"
)

// Command supplies the same flags to Cobra and the native argv renderer.
func (s Spec) Command() *cobra.Command {
	_, action, _ := strings.Cut(s.Name, ".")
	cmd := &cobra.Command{Use: cmp.Or(action, s.Name), Short: s.Description, Args: cobra.NoArgs}
	flags := cmd.Flags()
	// The operator SDK renders wire keys verbatim. Keep the conventional
	// hyphenated spelling in CLI help and accept the SDK spelling as an alias.
	flags.SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		return pflag.NormalizedName(strings.ReplaceAll(name, "_", "-"))
	})
	for _, field := range s.Fields() {
		attr := s.Field(field)
		desc, _ := attr["description"].(string)
		name := strings.ReplaceAll(field, "_", "-")
		switch attr["type"] {
		case "integer":
			value, _ := attr["default"].(int)
			flags.Int(name, value, desc)
		case "boolean":
			flags.Bool(name, false, desc)
		default:
			flags.String(name, "", desc)
		}
	}
	for field := range strings.FieldsSeq(s.Required) {
		if err := cmd.MarkFlagRequired(field); err != nil {
			panic(err) // Internal catalog declaration has no matching flag.
		}
	}
	return cmd
}

// Bind the native argument renderer without retaining any Cobra state or
// sending a typed invocation through the CLI.
func (s Spec) native(rt Runtime) op.Operation {
	root := &cobra.Command{Use: "wireless"}
	root.PersistentFlags().String("environment", "", "")
	group, _, nested := strings.Cut(s.Name, ".")
	cmd := s.Command()
	path := s.Name
	if nested {
		path = "inspect." + path
		inspect := &cobra.Command{Use: "inspect"}
		object := &cobra.Command{Use: group}
		root.AddCommand(inspect)
		inspect.AddCommand(object)
		object.AddCommand(cmd)
	} else {
		root.AddCommand(cmd)
	}
	route := op.Route{Path: path, Effect: "read", Flags: strings.Join(s.Fields(), " "), Required: s.Required}
	if rt.Bound {
		route.Fixed = []string{"--environment=" + cmp.Or(rt.Environment, "default")}
	}
	item, err := op.BindRoute(cmd, nil, route)
	if err != nil {
		panic(err) // A declared operation must have a matching native command.
	}
	item.ID = "wireless." + s.Name
	return item
}
