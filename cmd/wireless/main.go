// Command wireless is the multi-controller wireless operations tool.
package main

import (
	"os"

	"github.com/gatework/wireless/command"
)

func main() {
	os.Exit(command.Main(os.Args[1:]))
}
