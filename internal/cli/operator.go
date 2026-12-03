package cli

import (
	"context"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// OperatorCommands returns a fresh command tree for operation discovery.
func OperatorCommands() *cobra.Command { return (&app{}).root() }

// RunOperation executes a validated linked invocation with caller-owned output.
func RunOperation(ctx context.Context, args []string, out, errOut io.Writer) int {
	home, _ := os.UserHomeDir()
	return Run(ctx, args, Env{Stdin: strings.NewReader(""), Stdout: out, Stderr: errOut, Environ: os.Environ(), Home: home})
}
