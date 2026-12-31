package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	nbootstrap "github.com/gatework/netops/v2/bootstrap"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	native "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/inspection"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

// Exit codes.
const (
	ExitOK          = term.ExitOK
	ExitIncomplete  = term.ExitError
	ExitFindings    = term.ExitFindings
	ExitError       = term.ExitUsage
	ExitInterrupted = term.ExitInterrupted
)

var errFindings = errors.New("cli: findings above threshold")

var errNotFound = errors.New("cli: not found")

// Env is the process context the command runs in.
type Env struct {
	linked              bool
	OperatorEnvironment string
	Program             string
	Suite               bool // netops dispatch removed the wireless subcommand
	Stdin               io.Reader
	Stdout, Stderr      io.Writer
	Environ             []string
	Home                string
	Now                 func() time.Time
	// Configure supplies optional controller session overrides.
	Configure func(*bootstrap.Options)
}

// Command flags and mutable query state are owned by a single invocation.
// Each linked request constructs its own tree, including for concurrent calls.
type commandOptions struct {
	noSettings, live, offline, verbose                   bool
	configPath, envPath, environment, snapshot, cacheDir string
	controllers, excluded                                []string
	limit                                                int
}

type queryState struct {
	selected             map[netip.Addr]device.Device
	selector             device.Selector
	exclude              bool
	station              *stationRead
	trackWindow          bool
	journalTracks        map[wireless.MAC]roam.Track
	partialRead          error
	indexed, unavailable bool
	joinAuth             bool
}

type app struct {
	commandOptions
	queryState
	collectionPolicy     *nbootstrap.ResolvedCollection
	env                  Env
	invocation           *ncli.Invocation
	delivery             *ncli.Delivery
	json, resultReady    bool
	foregroundCollection bool
	cfg                  *bootstrap.Config
	known                map[netip.Addr]device.Device
	fresh                *workflow.Freshness
}

// Run executes the command line and returns the exit code.
func Run(ctx context.Context, args []string, env Env) (exitCode int) {
	if env.Now == nil {
		env.Now = time.Now
	}
	delivery := ncli.NewDelivery(env.Stdout, env.Stderr)
	output := delivery.Output
	defer delivery.Finish(&exitCode)
	env.Stdout = output
	a := &app{env: env, delivery: delivery}
	root := a.root() //nolint:contextcheck // cobra hands ctx to every command through cmd.Context()
	a.invocation = ncli.Configure(root)
	root.SetArgs(args)
	root.SetIn(env.Stdin)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	cmd, err := ncli.Execute(ctx, root)
	if code, ok := patrol.ExitCode(err); ok {
		return code
	}
	BindResult(cmd)
	err = queryIssue(a.queryError(cmd, err))
	ncli.ConfigureFailure(output, cmd, args, err)
	if errors.Is(err, errChangeUndecided) {
		return term.ExitUndecided
	}
	if writeErr := delivery.Err(); writeErr != nil {
		fmt.Fprintln(env.Stderr, output.Diagnostic(ncli.ExitCode(writeErr), writeErr.Error()))
		return ncli.ExitCode(writeErr)
	}
	if a.partialRead != nil && (err == nil || errors.Is(err, errFindings) || errors.Is(err, errNotFound)) {
		ncli.ConfigureFailure(output, cmd, args, queryIssue(a.partialRead))
		fmt.Fprintln(env.Stderr, output.Diagnostic(ExitIncomplete, errText(a.partialRead)))
		// Preserve an explicitly triggered threshold alongside the coverage warning.
		if !errors.Is(err, errFindings) {
			err = errIncomplete
		}
	}
	return a.exitCode(ctx, err)
}

func (a *app) exitCode(ctx context.Context, err error) int {
	output := a.delivery.Output
	switch {
	case err == nil:
		return ncli.ExitCode(nil)
	case ctx.Err() != nil || errors.Is(err, context.Canceled):
		return ncli.ExitCode(context.Canceled)
	case errors.Is(err, ncli.ErrNoData):
		fmt.Fprintln(a.env.Stderr, output.Diagnostic(ExitIncomplete, term.SingleLine(err.Error())))
		output.ReportStatus("failed")
		if a.resultReady {
			// Finish applies the explicit status and its exit code to the
			// pending typed result. No evidence must not look like a match.
			return ExitOK
		}
		return ExitIncomplete
	case errors.Is(err, errFindings):
		return ExitFindings
	case errors.Is(err, errNotFound), errors.Is(err, bootstrap.ErrNoTargets), errors.Is(err, errIncomplete), errors.Is(err, term.ErrAborted):
		return ExitIncomplete
	default:
		code := diagnosticExitCode(err)
		fmt.Fprintln(a.env.Stderr, output.Diagnostic(code, errText(err)))
		return code
	}
}

func diagnosticExitCode(err error) int {
	code := ncli.ExitCode(err)
	switch {
	case errors.Is(err, snapshot.ErrCorrupt):
		code = ExitIncomplete
	case errors.Is(err, wireless.ErrEmptyQuery), errors.Is(err, bootstrap.ErrOffline):
		code = ncli.ExitCode(ncli.ErrUsage)
	}
	return code
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{
		Use: "wireless [IP|MAC|账号|AP名]", Short: shortRoot, Long: longRoot, Example: rootExamples,
		SilenceUsage: true, SilenceErrors: true,
		// Anything that is not a subcommand is a lookup: the most common
		// question needs no command to remember.
		Args: func(cmd *cobra.Command, args []string) error {
			if err := cobra.MaximumNArgs(1)(cmd, args); err != nil {
				if hint := suggestion(cmd, args[0]); hint != "" {
					return fmt.Errorf("%w；建议使用 %s %s", err, term.ShellCommand(a.program()), hint)
				}
				return err
			}
			return nil
		},
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			BindResult(cmd)
			if (cmd.Flags().Changed("cache-dir") || cmd.Flags().Changed("journal")) && layoutFor(a.env).Managed() {
				return fmt.Errorf("%w: --cache-dir 和 --journal 已停用，请用 netops settings paths --module wireless 查看托管位置", bootstrap.ErrConfig)
			}
			if cmd.Flags().Changed("cache-dir") && strings.TrimSpace(a.cacheDir) == "" {
				return ncli.WithIssue(ncli.ErrUsage, "cache-dir", "invalid_value")
			}
			// Only a standalone collect may defer admission until target selection.
			a.foregroundCollection = cmd.Name() == "collect" && cmd.Parent() == cmd.Root() &&
				!a.env.linked && a.env.OperatorEnvironment == "" && layoutFor(a.env).Environ["GATEWORK_SERVICE_LIMITS"] != "1"
			if cmd.Name() != "watch" && !a.foregroundCollection {
				ctx, err := bootstrap.LocalRequest(cmd.Context())
				if err != nil {
					return err
				}
				cmd.SetContext(ctx)
			}
			if err := a.readSelector(cmd); err != nil {
				return err
			}
			return validateCounts(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cmd.Help()
			}
			return a.lookup(cmd.Context(), args[0])
		},
	}
	ncli.SetHelpProgram(root, a.program()...)
	root.Long = strings.ReplaceAll(root.Long, "wireless ", term.ShellCommand(a.program())+" ")
	root.Version = ncli.Version()
	f := root.PersistentFlags()
	f.BoolVar(&a.noSettings, "no-settings", false, "仅跳过可选模块设置，保留环境配置与凭据")
	f.StringVar(&a.environment, "environment", "", "设备清单与缓存所属环境")
	f.StringVar(&a.configPath, "settings", "", flagConfig)
	f.StringVar(&a.envPath, "env-file", "", flagEnvFile)
	f.StringVar(&a.snapshot, "snapshot", "", flagSnapshot)
	f.BoolVar(&a.json, "json", false, flagJSON)
	f.BoolVar(&a.live, "live", false, flagLive)
	f.BoolVar(&a.offline, "offline", false, flagOffline)
	root.MarkFlagsMutuallyExclusive("offline", "live")
	f.StringVar(&a.cacheDir, "cache-dir", "", flagCache)
	f.IntVar(&a.limit, "limit", defaultLimit, flagLimit)
	f.BoolVar(&a.verbose, "verbose", false, flagVerbose)
	f.StringArrayVar(&a.controllers, "select", nil, flagController)
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	duty := patrol.ModuleCommand("wireless", inspection.Patrol, layoutFor(a.env), a.program()...)
	review := patrol.ReviewCommand("wireless", inspection.Patrol, layoutFor(a.env))
	for _, cmd := range []*cobra.Command{duty, review} {
		ncli.ExcludeInheritedFlags(cmd, "live", "settings", "no-settings", "env-file", "snapshot", "select", "exclude", "cache-dir", "journal")
	}
	root.AddCommand(a.settingsCommand(), duty, review, a.inspectCommand())
	a.addDutyReads(root)
	root.AddCommand(
		a.collectCommand(), a.findCommand(), a.clientCommand(), a.apCommand(), a.authCommand(),
		a.conflictsCommand(), a.summaryCommand(), a.healthCommand(), a.changeCommand(), a.blockCommand(),
		a.rfCommand(), a.roamCommand(), a.trendCommand(), a.timelineCommand(), a.watchCommand(), a.statusCommand(), a.cacheCommand(), a.snapshotCommand(),
	)
	(ncli.Workflows{
		Query:    []string{"find", "client", "ap", "auth", "conflicts", "timeline"},
		Inspect:  []string{"patrol", "review", "coverage", "redundancy", "summary", "health", "rf", "roam", "trend", "status", "inspect"},
		Collect:  []string{"collect", "watch"},
		Evidence: []string{"cache", "snapshot"},
		Change:   []string{"change", "block"},
		Settings: []string{"settings"},
	}).Apply(root)
	return root
}

func (a *app) readSelector(cmd *cobra.Command) error {
	var err error
	a.exclude = cmd.Flags().Changed("exclude")
	if a.exclude {
		a.excluded, err = cmd.Flags().GetStringArray("exclude")
		if err != nil {
			return err
		}
	}
	a.selector, err = ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	return nil
}

// validateCounts runs before any command reads the cache or opens a controller.
func validateCounts(cmd *cobra.Command, _ []string) error {
	flags := cmd.Flags()
	if flags.Changed("since") {
		d, err := flags.GetDuration("since")
		if err != nil {
			return err
		}
		if d <= 0 {
			return fmt.Errorf("%w: --since 必须大于 0", ncli.ErrUsage)
		}
	}
	for _, name := range []string{"limit", "parallel", "rounds", "days", "top", "weak"} {
		// inspect client list uses a boolean --weak, while ap uses an integer threshold.
		if f := flags.Lookup(name); f != nil && f.Changed && f.Value.Type() == "int" {
			value, err := flags.GetInt(name)
			if err != nil {
				return err
			}
			if value < 0 {
				return fmt.Errorf("%w: --%s 必须大于或等于 0", ncli.ErrUsage, name)
			}
		}
	}
	return nil
}

// lookup answers a bare query: one associated station gets its full
// panel, several get a table, nothing gets a hint.
func (a *app) lookup(ctx context.Context, text string) error {
	q, err := wireless.ParseQuery(text)
	if err != nil {
		return err
	}
	ix, err := a.stationIndex(ctx, q, !a.json, true, wireless.StationDimensions()...)
	if err != nil {
		return err
	}
	r := ix.Find(q)
	err = a.lookupMatches(ctx, ix, q, r)
	if !a.json && errors.Is(err, errNotFound) {
		a.printf(msgLookupHint)
	}
	return err
}

func (a *app) config(ctx context.Context) (*bootstrap.Config, error) {
	return a.loadConfig(ctx, bootstrap.Options{})
}

func (a *app) loadConfig(ctx context.Context, opts bootstrap.Options) (*bootstrap.Config, error) {
	if a.cfg != nil {
		return a.cfg, nil
	}
	opts.Environment, opts.Offline, opts.Live = a.environment, opts.Offline || a.offline || opts.Query && !a.live, a.live
	opts.OperatorEnvironment = a.env.OperatorEnvironment
	opts.Snapshot, opts.NoSettings = a.snapshot, a.noSettings
	opts.ConfigPath, opts.EnvPath = a.configPath, a.envPath
	opts.Environ, opts.Home = a.env.Environ, a.env.Home
	if a.env.Configure != nil {
		a.env.Configure(&opts)
	}
	cfg, err := bootstrap.Load(ctx, opts)
	if err != nil {
		return nil, err
	}
	if a.cacheDir != "" {
		if err := cfg.SetCacheDirectory(a.cacheDir); err != nil {
			return nil, err
		}
	}
	cfg.Parallel = native.LimitParallel(ctx, cfg.Parallel, cfg.Parallel)
	a.cfg = cfg
	return cfg, nil
}

// targets records inventory identities so cached reads use the same selectors as collection.
func (a *app) targets(ctx context.Context, cfg *bootstrap.Config) ([]device.Device, error) {
	ds, err := cfg.SelectTargets(ctx, device.Selector{})
	if err != nil && !errors.Is(err, bootstrap.ErrNoTargets) {
		return nil, err
	}
	a.known = make(map[netip.Addr]device.Device, len(ds))
	selected := make([]device.Device, 0, len(ds))
	allow := native.DeviceAuthorization(ctx)
	a.selected = nil
	if len(ds) > 0 || allow != nil || cfg.Environment != nil || cfg.Snapshot != "" {
		a.selected = make(map[netip.Addr]device.Device, len(ds))
	}
	for _, d := range ds {
		if allow != nil && !allow("wireless", d) {
			continue
		}
		a.known[d.Mgmt] = d
		if a.selector.Match(d) {
			selected = append(selected, d)
			a.selected[d.Mgmt] = d
		}
	}
	if len(selected) == 0 {
		return nil, bootstrap.ErrNoTargets
	}
	return selected, nil
}

func (a *app) selects(host, name string) bool {
	addr, _ := netip.ParseAddr(host)
	d, ok := a.known[addr]
	if a.cfg != nil && a.cfg.Environment != nil {
		return ok && a.selector.Match(d) && !a.selector.Excludes(d, name)
	}
	if !ok {
		d = device.Device{Mgmt: addr, Platform: h3c.Platform}.Normalize()
	}
	return a.selector.MatchNames(d, name)
}

// emitJSON writes {"freshness": ..., "result": v}. Freshness is present
// whenever the result was computed from the cache.
func (a *app) emitJSON(v any) error {
	var fresh any
	if a.fresh != nil {
		fresh = a.fresh
	}
	err := a.invocation.WriteResult(v, fresh)
	a.resultReady = err == nil
	return err
}

func (a *app) printf(format string, args ...any) {
	_ = term.Printf(a.env.Stdout, format, args...)
}

func sysnameOf(prompt string) string { return strings.Trim(strings.TrimSpace(prompt), "<>[]") }

// errText words an error for the operator. Known conditions get a plain
// explanation; anything else keeps its detail after a Chinese prefix.
func errText(err error) string {
	switch {
	case errors.Is(err, wireless.ErrEmptyQuery):
		return errEmptyQuery
	case errors.Is(err, wireless.ErrInvalidMAC):
		return errInvalidMAC
	case errors.Is(err, bootstrap.ErrOffline):
		return "离线模式下无法连接控制器，请使用在线模式执行此操作"
	case errors.Is(err, bootstrap.ErrCredentials):
		return errNoLogin
	case errors.Is(err, bootstrap.ErrConfig):
		return errConfigPrefix + err.Error()
	case errors.Is(err, ncli.ErrUsage):
		if strings.Contains(err.Error(), "--help") {
			return errUsagePrefix + err.Error()
		}
		return errUsagePrefix + err.Error() + errUsageHint
	}
	return errPrefix + err.Error()
}

func (a *app) queryError(cmd *cobra.Command, err error) error {
	if a.indexed && cmd != nil && cmd.Name() != "change" {
		a.checkQuery()
		if errors.Is(err, errNotFound) && a.partialRead == nil && !a.unavailable {
			err = nil
		}
	}
	if a.unavailable && (err == nil || errors.Is(err, errIncomplete) || errors.Is(err, errNotFound) || errors.Is(err, errFindings)) {
		err = ncli.ErrNoData
	}
	return err
}
