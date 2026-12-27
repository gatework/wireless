package cli

import (
	"errors"
	"io/fs"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/cachecmd"
	"github.com/gatework/netops/v2/store/snapshot"
)

// The native suite view can inspect a shared cache. A linked service exposes
// only the runtime evidence its own module can replay against the inventory.
func (a *app) snapshotCommand() *cobra.Command {
	group := cachecmd.Snapshots(a.resolveCacheScope)
	if a.env.OperatorEnvironment != "" {
		for _, cmd := range group.Commands() {
			run := cmd.RunE
			cmd.RunE = func(cmd *cobra.Command, args []string) error {
				return a.wirelessSnapshot(cmd, args, run)
			}
		}
	}
	return group
}

func (a *app) wirelessSnapshot(cmd *cobra.Command, args []string, show func(*cobra.Command, []string) error) error {
	ctx := cmd.Context()
	cfg, err := a.localCacheConfig(ctx)
	if err != nil {
		return err
	}
	if cfg.Environment == nil {
		if cmd.Name() == "show" {
			return ncli.ErrNoData
		}
		return ncli.WriteCommandResult(cmd, []string{}, nil)
	}
	dir := cfg.Environment.Storage().Snapshots
	if cmd.Name() == "show" {
		set, err := snapshot.OpenSetAt(ctx, dir, args[0])
		if errors.Is(err, fs.ErrNotExist) {
			return ncli.ErrNoData
		}
		if err != nil {
			return err
		}
		if !cfg.AcceptsSnapshot(set) {
			return ncli.ErrNoData
		}
		return show(cmd, args)
	}
	ids := []string{}
	candidates, err := snapshot.SetIDsAt(dir)
	if err != nil {
		return err
	}
	for _, id := range candidates {
		set, err := snapshot.OpenSetAt(ctx, dir, id)
		if err != nil {
			return err
		}
		if cfg.AcceptsSnapshot(set) {
			ids = append(ids, id)
		}
	}
	return ncli.WriteCommandResult(cmd, ids, nil)
}
