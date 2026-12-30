package cli

import (
	"slices"

	"github.com/gatework/netops/v2/term"
)

// nextCommand never carries a live read or write into a follow-up. Keep
// selection flags separate so repeated selectors and exclusions survive.
func (a *app) nextCommand(args ...string) string {
	return a.scopedCommand(a.controllers, args...)
}

func (a *app) program() []string {
	if a.env.Program == "" {
		if a.env.Suite {
			return []string{"netops", "wireless"}
		}
		return []string{"wireless"}
	}
	if a.env.Suite {
		return []string{a.env.Program, "wireless"}
	}
	return []string{a.env.Program}
}

func (a *app) scopedCommand(selected []string, args ...string) string {
	return a.commandIn(a.environment, selected, args...)
}

// Pin a resolved environment even when the original command used the default.
func (a *app) commandIn(environment string, selected []string, args ...string) string {
	argv := append(a.program(), args...)
	if environment != "" {
		argv = append(argv, "--environment", environment)
	}
	if a.configPath != "" {
		argv = append(argv, "--settings", a.configPath)
	} else if a.noSettings {
		argv = append(argv, "--no-settings")
	}
	for _, pick := range selected {
		argv = append(argv, "--select", pick)
	}
	for _, skip := range a.excluded {
		argv = append(argv, "--exclude", skip)
	}
	switch {
	case slices.Contains([]string{"coverage", "redundancy", "inspect", "timeline", "trend"}, args[0]):
		// History has its own explicit batch or interval, never a runtime snapshot.
	case (args[0] == "collect" || args[0] == "health") && slices.Contains(args, "--dry-run"):
		// Only preview collection against the current inventory.
	default:
		if id := a.fixedSnapshot(); id != "" {
			argv = append(argv, "--snapshot", id)
		}
		if a.cacheDir != "" {
			argv = append(argv, "--cache-dir", a.cacheDir)
		}
		argv = append(argv, "--offline")
	}
	return term.ShellCommand(argv)
}

func (a *app) fixedSnapshot() string {
	if a.cfg != nil && a.cfg.SnapshotSet != nil {
		return a.cfg.SnapshotSet.ID
	}
	return a.snapshot
}
