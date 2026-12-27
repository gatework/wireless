// Command wireless is the multi-controller wireless operations tool.
package main

import (
	"context"
	"os"

	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/wireless/internal/cli"
)

func main() {
	os.Exit(ncli.RunAppProcess("wireless", cli.OperatorCommands, cli.BindResult, run))
}

func run(ctx context.Context) int {
	home, _ := os.UserHomeDir()
	return cli.Run(ctx, os.Args[1:], cli.Env{
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Environ: os.Environ(), Home: home,
	})
}
