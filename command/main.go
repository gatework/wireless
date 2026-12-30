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
func Main(args []string) int {
	return ncli.RunAppProcessArgs("wireless", args, Commands, cli.BindResult, func(ctx context.Context) int {
		return run(ctx, args)
	})
}

func run(ctx context.Context, args []string) int {
	home, _ := os.UserHomeDir()
	return cli.Run(ctx, args, cli.Env{
		Program: os.Args[0], Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Environ: os.Environ(), Home: home,
	})
}

// Commands exposes a fresh tree for offline discovery without starting the application.
func Commands() *cobra.Command { return cli.ProcessCommands() }
