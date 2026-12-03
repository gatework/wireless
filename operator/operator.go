// Package operator exposes the wireless operator tasks to linked clients.
package operator

import (
	op "github.com/gatework/netops/operator"
	domain "github.com/gatework/wireless/internal/cli"
)

// Operations returns the executable tasks and human-operated routes.
func Operations() []op.Operation {
	return op.Catalog(domain.OperatorCommands(), domain.RunOperation, []op.Route{
		{Path: "watch", Effect: "watch", Flags: "interval rounds"},
		{Path: "cache.status", Effect: "read"},
		{Path: "cache.refresh", Effect: "collect"},
		{Path: "", Effect: "read", Operands: "target", Action: "lookup"},
		{Path: "find", Effect: "read", Operands: "target", Flags: "verbose snapshot limit"},
		{Path: "client", Effect: "read", Operands: "target", Flags: "verbose snapshot"},
		{Path: "ap", Effect: "read", Flags: "verbose snapshot"},
		{Path: "roam", Effect: "read", Flags: "verbose snapshot"},
		{Path: "auth", Effect: "read", Flags: "snapshot limit"},
		{Path: "rf", Effect: "read", Flags: "snapshot"},
		{Path: "conflicts", Effect: "read", Flags: "snapshot"},
		{Path: "health", Action: "collect", Effect: "collect", Flags: "fail-on detail max-age", Fixed: []string{"--collect"}},
		{Path: "health", Effect: "read", Flags: "fail-on snapshot detail"},
		{Path: "block.list", Effect: "read", Flags: "snapshot"},
		{Path: "summary", Effect: "read", Flags: "snapshot"},
		{Path: "status", Effect: "read", Flags: "snapshot"},
		{Path: "collect", Effect: "collect", Flags: "max-age dry-run"},
		{Path: "change", Effect: "plan", Action: "plan", Operands: "target", Flags: "action snapshot", Required: "action"},
		{Path: "settings.show", Effect: "read"},
		{Path: "settings.validate", Effect: "read"},
		{Path: "snapshot.list", Effect: "read"},
		{Path: "snapshot.show", Effect: "read", Operands: "target"},
		{Path: "change", Effect: "read", Action: "show"},
		{Path: "change", Effect: "operator_cli", Action: "apply"},
		{Path: "change", Effect: "verify", Action: "verify"},
	})
}
