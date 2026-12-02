package cli

import (
	"strings"

	"github.com/spf13/cobra"
)

// suggestion returns the subcommand a mistyped first word most likely
// meant, so "wireless fnd x" hints at find instead of searching "fnd x".
func suggestion(root *cobra.Command, word string) string {
	if len(word) < 2 || strings.ContainsAny(word, ".:-/*") {
		return ""
	}
	if root.SuggestionsMinimumDistance <= 0 {
		root.SuggestionsMinimumDistance = 2
	}
	for _, s := range root.SuggestionsFor(word) {
		return s
	}
	return ""
}
