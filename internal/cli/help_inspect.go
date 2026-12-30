package cli

import (
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
)

// HelpCommands builds the same tree for offline discovery as for execution.
func HelpCommands(program string, suite bool) *cobra.Command {
	root := (&app{env: Env{Program: program, Suite: suite}}).root()
	ncli.Configure(root)
	return root
}

// Inline references to inspect lookups should be runnable from the same
// executable as the help topic, including after dispatch by the suite.
func (a *app) inspectHelp(cmd *cobra.Command) {
	prefix := " " + term.ShellCommand(a.program()) + " inspect "
	cmd.Long = strings.ReplaceAll(cmd.Long, " inspect ", prefix)
	for _, name := range []string{"collection-id", "ap-key", "device-key"} {
		if f := cmd.Flags().Lookup(name); f != nil {
			f.Usage = strings.ReplaceAll(f.Usage, " inspect ", prefix)
		}
	}
}
