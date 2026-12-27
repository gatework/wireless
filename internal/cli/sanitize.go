package cli

import "github.com/gatework/netops/v2/term"

// safe escapes control and invisible format characters in device text
// before it reaches the terminal.
func safe(s string) string { return term.Sanitize(s) }
