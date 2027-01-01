package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/inspection"
)

// ResultVersion is shared by the command tree and linked operation catalog.
// A payload revision does not change the version of the outer envelope.
func ResultVersion(id string) int {
	switch strings.TrimSuffix(id, ".live") {
	case "collect", "collect.preview":
		return 3
	case "lookup", "find", "client", "ap", "auth", "conflicts", "rf", "roam", "trend", "summary", "timeline", "health", "health.collect", "block.list", "status", "cache.refresh", "watch", "cache.status", "change.plan", "change.verify", "change.show", "change.apply":
		return 2
	default:
		return inspection.ResultVersion(id)
	}
}

func resultSchema(id string) string {
	return fmt.Sprintf("wireless.%s.v%d", id, ResultVersion(id))
}

// BindResult selects the linked operation, including on validation errors.
func BindResult(cmd *cobra.Command) {
	if cmd == nil {
		return
	}
	id := strings.TrimPrefix(strings.ReplaceAll(cmd.CommandPath(), " ", "."), "wireless.")
	id = strings.TrimPrefix(id, "inspect.")
	flag := func(name string) bool {
		f := cmd.Flags().Lookup(name)
		return f != nil && f.Changed && f.Value.String() != "" && (f.Value.Type() != "bool" || f.Value.String() == "true")
	}
	switch id {
	case "wireless":
		if flag("version") || cmd.Flags().NArg() == 0 {
			return
		}
		id = "lookup"
	case "change":
		var action string
		for _, name := range []string{"plan", "show", "verify", "apply"} {
			if flag(name) {
				if action != "" {
					return
				}
				action = name
			}
		}
		if action == "" {
			return
		}
		id += "." + action
	case "collect", "cache.import", "settings.import":
		if flag("dry-run") {
			id += ".preview"
		}
	case "health":
		if flag("collect") {
			id += ".collect"
		}
	}
	switch id {
	case "lookup", "find", "client", "ap", "auth", "conflicts", "rf", "roam", "summary", "health", "block.list":
		if flag("live") {
			id += ".live"
		}
	}
	ncli.SetResultSchema(cmd, resultSchema(id))
}

func queryIssue(err error) error {
	if _, ok := term.IssueOf(err); ok {
		return err
	}
	switch {
	case errors.Is(err, ncli.ErrNoData), errors.Is(err, errIncomplete):
		return term.WithIssue(err, term.Issue{Code: "insufficient_evidence"})
	case errors.Is(err, bootstrap.ErrCredentials):
		return term.WithIssue(err, term.Issue{Code: "no_credentials"})
	case errors.Is(err, bootstrap.ErrNoTargets):
		return term.WithIssue(err, term.Issue{Code: "inventory_incomplete"})
	}
	if code := failure.Primary(err); code.Valid() && code != failure.CodeInternal {
		return term.WithIssue(err, term.Issue{Code: code.String()})
	}
	return err
}
