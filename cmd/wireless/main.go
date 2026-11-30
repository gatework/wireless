// Command wireless is the multi-controller wireless operations tool.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"

	nterm "github.com/gatework/netops/term"

	"github.com/gatework/wireless/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := nterm.RunQuiet(ctx, os.Stdin, os.Stderr, run)
	stop()
	os.Exit(code)
}

func run(ctx context.Context) int {
	home, _ := os.UserHomeDir()
	return cli.Run(ctx, os.Args[1:], cli.Env{
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Environ: os.Environ(), Home: home,
		Interactive: term.IsTerminal(int(os.Stdin.Fd())),
	})
}
