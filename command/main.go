// Package command provides the shared process entry point for wireless.
package command

import (
	"context"
	"os"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/wireless/internal/cli"
)

// Main runs one wireless invocation.
func Main(args []string) int { return mainArgs(args, false) }

// SuiteMain retains the suite prefix in copyable commands after dispatch.
func SuiteMain(args []string) int { return mainArgs(args, true) }

func mainArgs(args []string, suite bool) int {
	commands := func() *cobra.Command {
		return cli.HelpCommands(os.Args[0], suite)
	}
	return ncli.RunAppProcessArgs("wireless", args, commands, cli.BindResult, func(ctx context.Context) int {
		return run(ctx, args, suite)
	})
}

func run(ctx context.Context, args []string, suite bool) int {
	home, _ := os.UserHomeDir()
	return cli.Run(ctx, args, cli.Env{
		Program: os.Args[0], Suite: suite, Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Environ: os.Environ(), Home: home,
	})
}

// Commands exposes a fresh tree for offline discovery without starting the application.
func Commands() *cobra.Command { return cli.ProcessCommands() }

// SuiteCommands exposes offline metadata for the mounted netops domain.
func SuiteCommands() *cobra.Command { return cli.HelpCommands("netops", true) }
