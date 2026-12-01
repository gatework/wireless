package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"syscall"
	"time"

	nboot "github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/settings"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/snapshot"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gatework/netops/term"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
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

// errNotFound marks a query that matched nothing; it exits 1.
var errFindings = errors.New("cli: findings above threshold")

var errNotFound = errors.New("cli: not found")

// Env is the process context the command runs in.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Environ        []string
	Home           string
	// Interactive reports whether stdin is a terminal.
	Interactive bool
	Now         func() time.Time
}

// app holds global flags and lazily built resources for one invocation.
type app struct {
	invocation  *ncli.Invocation
	env         Env
	noSettings  bool
	configPath  string
	envPath     string
	environment string
	snapshot    string
	json        bool
	live        bool
	offline     bool
	cacheDir    string
	limit       int
	verbose     bool
	controllers []string
	exclude     bool
	selector    device.Selector
	matched     map[netip.Addr]bool
	cfg         *bootstrap.Config
	station     *stationRead
	partialRead error
	fresh       *workflow.Freshness
}

// Run executes the command line and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	a := &app{env: env}
	root := a.root() //nolint:contextcheck // cobra hands ctx to every command through cmd.Context()
	a.invocation = ncli.Configure(root)
	root.SetArgs(args)
	root.SetIn(env.Stdin)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	err := root.ExecuteContext(ctx)
	if a.partialRead != nil && (err == nil || errors.Is(err, errFindings) || errors.Is(err, errNotFound)) {
		fmt.Fprintln(env.Stderr, errText(a.partialRead))
		err = errIncomplete
	}
	switch {
	case err == nil:
		return ExitOK
	case ctx.Err() != nil || errors.Is(err, context.Canceled):
		return ExitInterrupted
	case errors.Is(err, errFindings):
		return ExitFindings
	case errors.Is(err, errNotFound), errors.Is(err, bootstrap.ErrNoTargets), errors.Is(err, errIncomplete), errors.Is(err, errAborted):
		return ExitIncomplete
	default:
		fmt.Fprintln(env.Stderr, errText(err))
		if errors.Is(err, snapshot.ErrCorrupt) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.ErrShortWrite) || errors.Is(err, syscall.EPIPE) {
			return ExitIncomplete
		}
		return ExitError
	}
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{
		Use: "wireless [IP|MAC|账号|AP名]", Short: shortRoot, Long: longRoot,
		SilenceUsage: true, SilenceErrors: true,
		// Anything that is not a subcommand is a lookup: the most common
		// question needs no command to remember.
		Args: cobra.ArbitraryArgs,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			var err error
			a.selector, err = ncli.DeviceSelector(cmd)
			a.exclude = cmd.Flags().Changed("exclude")
			if err != nil {
				return err
			}
			return validateCounts(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cmd.Help()
			}
			err := a.lookup(cmd.Context(), strings.Join(args, " "))
			if errors.Is(err, errNotFound) && len(args) > 1 {
				if s := suggestion(cmd, args[0]); s != "" {
					fmt.Fprintf(a.env.Stderr, msgDidYouMean, args[0], s, strings.Join(args[1:], " "))
				}
			}
			return err
		},
	}
	root.Version = ncli.Version()
	root.SetGlobalNormalizationFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		switch name {
		case "controller":
			return "select"
		case "config":
			return "settings"
		case "cache":
			return "cache-dir"
		default:
			return pflag.NormalizedName(name)
		}
	})
	f := root.PersistentFlags()
	f.BoolVar(&a.noSettings, "no-settings", false, "跳过自动发现的设置与凭据文件")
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
	f.StringArrayVarP(&a.controllers, "select", "c", nil, flagController)
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.AddCommand(settings.Command(nboot.Env{App: "wireless", Environ: nboot.Environ(a.env.Environ), Home: a.env.Home}, bootstrap.ValidateSettings))
	root.AddCommand(
		a.collectCommand(), a.findCommand(), a.clientCommand(), a.apCommand(), a.authCommand(),
		a.conflictsCommand(), a.summaryCommand(), a.healthCommand(), a.kickCommand(), a.blockCommand(),
		a.rfCommand(), a.roamCommand(), a.watchCommand(), a.statusCommand(), a.cacheCommand(),
	)
	groups := map[string]string{
		"find": groupFind, "client": groupFind, "ap": groupFind, "auth": groupFind, "conflicts": groupFind,
		"summary": groupAnalyze, "health": groupAnalyze, "rf": groupAnalyze, "roam": groupAnalyze,
		"collect": groupCache, "watch": groupCache,
		"kick": groupAction, "block": groupAction,
	}
	for _, c := range root.Commands() {
		if g, ok := groups[c.Name()]; ok {
			c.GroupID = g
		}
	}
	localize(root)
	return root
}

// validateCounts runs before any command reads the cache or opens a controller.
func validateCounts(cmd *cobra.Command, _ []string) error {
	flags := cmd.Flags()
	for _, name := range []string{"limit", "parallel", "rounds", "days", "top"} {
		if flags.Changed(name) {
			value, err := flags.GetInt(name)
			if err != nil {
				return err
			}
			if value < 0 {
				return fmt.Errorf("--%s 必须大于或等于 0", name)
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
	ix, err := a.stationIndex(ctx, q, !a.json, true, clientDimensions...)
	if err != nil {
		return err
	}
	r := ix.Find(q)
	if len(r.Clients) == 1 && !a.json {
		return a.showClients(ctx, ix, r.Clients, defaultSince)
	}
	err = a.writeMatches(q, r)
	if !a.json && errors.Is(err, errNotFound) {
		a.printf(msgLookupHint)
	}
	return err
}

func (a *app) config(ctx context.Context) (*bootstrap.Config, error) {
	return a.loadConfig(ctx, false)
}

func (a *app) loadConfig(ctx context.Context, query bool) (*bootstrap.Config, error) {
	if a.cfg != nil {
		return a.cfg, nil
	}
	cfg, err := bootstrap.Load(ctx, bootstrap.Options{
		Query:       query,
		Environment: a.environment, Offline: a.offline, Live: a.live, Snapshot: a.snapshot, NoSettings: a.noSettings, ConfigPath: a.configPath, EnvPath: a.envPath, Environ: a.env.Environ, Home: a.env.Home,
	})
	if err != nil {
		return nil, err
	}
	if a.cacheDir != "" {
		cfg.CacheDir = a.cacheDir
	}
	switch {
	case a.offline:
		cfg.Cache.Mode = workflow.ModeOffline
	case a.live:
		cfg.Cache.Mode = workflow.ModeLive
	}
	a.cfg = cfg
	return cfg, nil
}

// targets keeps the addresses selected by inventory metadata for matching
// cached captures, which carry only the device address and prompt.
func (a *app) targets(ctx context.Context, cfg *bootstrap.Config) ([]device.Device, error) {
	ds, err := cfg.SelectTargets(ctx, a.selector)
	a.matched = make(map[netip.Addr]bool, len(ds))
	for _, d := range ds {
		a.matched[d.Mgmt] = true
	}
	return ds, err
}

func (a *app) selects(host, name string) bool {
	addr, _ := netip.ParseAddr(host)
	if a.cfg != nil && a.cfg.Environment != nil {
		return a.matched[addr]
	}
	if a.matched[addr] {
		return true
	}
	return a.selector.Match(device.Device{Mgmt: addr, Name: name, Platform: h3c.Platform}.Normalize())
}

// emitJSON writes {"freshness": ..., "result": v}. Freshness is present
// whenever the result was computed from the cache.
func (a *app) emitJSON(v any) error {
	if a.fresh == nil {
		return a.invocation.WriteResult(v, nil)
	}
	return a.invocation.WriteResult(v, a.fresh)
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
	case strings.Contains(err.Error(), "unknown flag") || strings.Contains(err.Error(), "unknown shorthand") ||
		strings.Contains(err.Error(), "invalid argument") || strings.Contains(err.Error(), "accepts "):
		return errUsagePrefix + err.Error() + errUsageHint
	}
	return errPrefix + err.Error()
}
