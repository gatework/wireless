package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/settings"
	operation "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/wireless/internal/bootstrap"
)

// ProcessCommands returns the full command tree for startup flag parsing,
// including native reads that bypass the linked operation catalog.
func ProcessCommands() *cobra.Command {
	return HelpCommands("", false)
}

// OperatorCommands returns a fresh command tree for operation discovery.
func OperatorCommands() *cobra.Command {
	root := ProcessCommands()
	// Native inspection operations already have typed handlers. Avoid a second,
	// implicit CLI handoff for every inspect command.
	for _, c := range root.Commands() {
		switch c.Name() {
		case "inspect", "patrol", "review", "coverage", "redundancy":
			root.RemoveCommand(c)
		}
	}
	return root
}

// RunOperation executes a validated linked invocation with caller-owned output.
func RunOperation(ctx context.Context, args []string, out, errOut io.Writer) int {
	return RunOperatorEnvironment(ctx, "", args, out, errOut)
}

// RunOperatorEnvironment pins configuration and inventory for one linked invocation.
func RunOperatorEnvironment(ctx context.Context, network string, args []string, out, errOut io.Writer) int {
	home, _ := os.UserHomeDir()
	environ := os.Environ()
	if os.Getenv("GATEWORK_HOME") != "" && os.Getenv("GATEWORK_ENVIRONMENT") == "" {
		if selected := ncli.InvocationEnvironment(ProcessCommands, args, network); selected != "" {
			environ = append(environ, "GATEWORK_ENVIRONMENT="+selected)
		}
	}
	return Run(ctx, args, Env{linked: true, OperatorEnvironment: network, Stdin: strings.NewReader(""), Stdout: out, Stderr: errOut, Environ: environ, Home: home})
}

func (a *app) loadStationReview(ctx context.Context, cfg *bootstrap.Config, root, id string, live bool) (*bootstrap.StationReview, error) {
	review, err := bootstrap.LoadPlans(ctx, root, id, cfg.Vendor())
	allow := operation.DeviceAuthorization(ctx)
	if err == nil && (live || a.env.OperatorEnvironment != "" || allow != nil) {
		err = cfg.CheckStationScope(ctx, review, allow)
	}
	return review, err
}

func (a *app) settingsCommand() *cobra.Command {
	layout := nboot.Env{App: "wireless", Environ: nboot.Environ(a.env.Environ), Home: a.env.Home}
	validate := settings.WithSnapshotIDs(func(body []byte) error {
		return bootstrap.ValidateLayoutSettings(layout, body)
	}, "snapshot")
	if a.env.OperatorEnvironment == "" {
		return settings.Command(layout, validate)
	}
	validateDocument := func(ctx context.Context, doc nboot.SettingsFile) error {
		if err := validate(doc.Body); err != nil {
			return err
		}
		var refs struct {
			Environment string
			Snapshot    string
		}
		if err := yaml.Unmarshal(doc.Body, &refs); err != nil {
			return err
		}
		if refs.Environment != "" && refs.Environment != a.env.OperatorEnvironment {
			return fmt.Errorf("%w: settings belong to another environment", bootstrap.ErrConfig)
		}
		if refs.Snapshot == "" {
			return nil
		}
		cfg, err := a.loadConfig(ctx, bootstrap.Options{Current: true, Offline: true})
		if err != nil {
			return err
		}
		if cfg.Environment == nil {
			return bootstrap.ErrNoTargets
		}
		set, err := snapshot.OpenSetAt(ctx, cfg.Environment.Storage().Snapshots, refs.Snapshot)
		if err != nil {
			return err
		}
		if !cfg.AcceptsSnapshot(set) {
			return ncli.ErrNoData
		}
		return nil
	}
	group := settings.DocumentCommand(layout, validateDocument)
	show, _, _ := group.Find([]string{"show"})
	show.RunE = a.effectiveSettings(layout, validateDocument, true)
	check, _, _ := group.Find([]string{"validate"})
	run := check.RunE
	check.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 {
			return run(cmd, args)
		}
		return a.effectiveSettings(layout, validateDocument, false)(cmd, args)
	}
	return group
}

func (a *app) effectiveSettings(layout nboot.Env, validate func(context.Context, nboot.SettingsFile) error, show bool) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, _ []string) error {
		cfg, err := a.loadConfig(cmd.Context(), bootstrap.Options{Current: true, Offline: true})
		if err != nil {
			return err
		}
		doc, err := layout.ReadSettings(cmd.Context(), "", false)
		if err != nil {
			return err
		}
		if doc.Path != cfg.Path {
			doc = nboot.SettingsFile{}
		}
		if show {
			return ncli.WriteCommandResult(cmd, settings.DescribeResolved(layout, doc, cfg.Environment, ""), nil)
		}
		if doc.Path != "" {
			if err := validate(cmd.Context(), doc); err != nil {
				return err
			}
		}
		return ncli.WriteCommandResult(cmd, map[string]any{"valid": true, "path": doc.Path}, nil)
	}
}
