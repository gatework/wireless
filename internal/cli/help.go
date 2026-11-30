package cli

import (
	"strings"

	"github.com/spf13/cobra"
)

// Command groups, in the order an operator works.
const (
	groupFind    = "find"
	groupAnalyze = "analyze"
	groupCache   = "cache"
	groupAction  = "action"
)

func localize(root *cobra.Command) {
	root.AddGroup(
		&cobra.Group{ID: groupFind, Title: titleFind},
		&cobra.Group{ID: groupAnalyze, Title: titleAnalyze},
		&cobra.Group{ID: groupCache, Title: titleCache},
		&cobra.Group{ID: groupAction, Title: titleAction},
	)
}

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
