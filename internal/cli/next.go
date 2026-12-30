package cli

import "github.com/gatework/netops/v2/term"

// nextCommand never carries a live read or write into a follow-up. Keep
// selection flags separate so repeated selectors and exclusions survive.
func (a *app) nextCommand(args ...string) string {
	return a.scopedCommand(a.controllers, args...)
}

func (a *app) scopedCommand(selected []string, args ...string) string {
	program := "wireless"
	if a.env.Program != "" {
		program = a.env.Program
	}
	argv := append([]string{program}, args...)
	if a.environment != "" {
		argv = append(argv, "--environment", a.environment)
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
	switch args[0] {
	case "inspect", "timeline", "trend":
		// History has its own explicit batch or interval, never a runtime snapshot.
	case "collect":
		// Only used to preview a scoped repair for the current cache.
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
