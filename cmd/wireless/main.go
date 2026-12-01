// Command wireless is the multi-controller wireless operations tool.
package main

import (
	"context"
	"os"

	"golang.org/x/term"

	ncli "github.com/gatework/netops/cli"

	"github.com/gatework/wireless/internal/cli"
)

func main() {
	os.Exit(ncli.RunProcess(run))
}

func run(ctx context.Context) int {
	home, _ := os.UserHomeDir()
	return cli.Run(ctx, os.Args[1:], cli.Env{
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Environ: os.Environ(), Home: home,
		Interactive: term.IsTerminal(int(os.Stdin.Fd())),
	})
}
