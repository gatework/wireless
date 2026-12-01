package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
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

// errNotFound marks an otherwise successful query with an empty result.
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
	// Configure can inject the controller transport, recorder and logger.
	Configure func(*bootstrap.Options)
}

// app holds global flags and lazily built resources for one invocation.
type app struct {
	invocation        *ncli.Invocation
	env               Env
	noSettings        bool
	environment       string
	offline           bool
	deviceAccess      bool
	requireLiveSource bool
	configPath        string
	envPath           string
	snapshot          string
	json              bool
	collectFirst      bool
	maxAge            time.Duration
	selector          device.Selector
	incomplete        bool
	quiet             bool
	cacheDir          string
	limit             int
	parallel          int
	verbose           bool

	cfg *bootstrap.Config
	// fresh is the freshness of the last loaded index, reported with
	// every JSON result.
	fresh *workflow.Freshness
}

// Run executes the command line and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	stdout := ncli.CheckedWriter(env.Stdout)
	env.Stdout = stdout
	a := &app{env: env}
	root := a.root() //nolint:contextcheck // cobra hands ctx to every command through cmd.Context()
	a.invocation = ncli.Configure(root)
	root.SetArgs(args)
	root.SetIn(env.Stdin)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	err := root.ExecuteContext(ctx)
	switch {
	case ctx.Err() != nil || errors.Is(err, context.Canceled):
		return ExitInterrupted
	case stdout.Err() != nil:
		fmt.Fprintln(env.Stderr, "写入标准输出失败：", stdout.Err())
		return ExitIncomplete
	case err == nil || errors.Is(err, errFindings) || errors.Is(err, errNotFound):
		return ncli.Outcome(a.incomplete, errors.Is(err, errFindings))
	case errors.Is(err, bootstrap.ErrNoTargets):
		fmt.Fprintln(env.Stderr, "当前选区没有控制器，请检查设备选择条件和设置中的控制器清单。")
		return ExitIncomplete
	case errors.Is(err, errIncomplete), errors.Is(err, errAborted):
		return ExitIncomplete
	default:
		fmt.Fprintln(env.Stderr, errText(err))
		var pathErr *fs.PathError
		if !errors.Is(err, bootstrap.ErrConfig) && (errors.As(err, &pathErr) || errors.Is(err, snapshot.ErrCorrupt)) {
			return ExitIncomplete
		}
		if errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.ErrShortWrite) || errors.Is(err, syscall.EPIPE) {
			return ExitIncomplete
		}
		return ExitError
	}
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{
		Use: "wireless [IP|MAC|账号|AP名]", Short: shortRoot, Long: longRoot,
		Example:      "  wireless collect\n  wireless health\n  wireless health --collect --select AC-*",
		SilenceUsage: true, SilenceErrors: true,
		// Anything that is not a subcommand is a lookup: the most common
		// question needs no command to remember.
		Args:              cobra.ArbitraryArgs,
		PersistentPreRunE: a.validate,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cmd.Help()
			}
			err := a.lookup(cmd.Context(), strings.Join(args, " "))
			if errors.Is(err, errNotFound) && len(args) > 1 {
				if s := suggestion(cmd, args[0]); s != "" {
					return fmt.Errorf("%w：请检查子命令 %q，可用 wireless %s %s", ncli.ErrUsage, args[0], s, strings.Join(args[1:], " "))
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
		case "cache-dir":
			return "collection-dir"
		case "live":
			return "collect"
		case "config":
			return "settings"
		default:
			return pflag.NormalizedName(name)
		}
	})
	f := root.PersistentFlags()
	f.BoolVar(&a.noSettings, "no-settings", false, "跳过自动发现的设置与凭据文件")
	f.StringVar(&a.environment, "environment", "", "设备清单与缓存所属环境")
	f.BoolVar(&a.offline, "offline", false, "只读取已保存的观测")
	f.StringVar(&a.configPath, "settings", "", flagConfig)
	f.StringVar(&a.envPath, "env-file", "", flagEnvFile)
	f.StringVar(&a.snapshot, "snapshot", "", flagSnapshot)
	f.BoolVar(&a.quiet, "quiet", false, "隐藏采集进度")
	f.BoolVar(&a.json, "json", false, flagJSON)
	ncli.CollectionFlags(root.Flags(), &a.collectFirst, &a.maxAge)
	f.StringVar(&a.cacheDir, "collection-dir", "", flagCache)
	f.IntVar(&a.limit, "limit", defaultLimit, flagLimit)
	f.IntVar(&a.parallel, "parallel", 0, flagParallel)
	f.BoolVar(&a.verbose, "verbose", false, flagVerbose)
	f.StringArrayP("select", "c", nil, flagController)
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	root.AddCommand(settings.Command(nboot.Env{App: "wireless", Environ: nboot.Environ(a.env.Environ), Home: a.env.Home}, bootstrap.ValidateSettings))
	for _, query := range []*cobra.Command{a.locateCommand(), a.clientCommand(), a.apCommand(), a.authCommand(), a.conflictsCommand(), a.summaryCommand(), a.healthCommand(), a.rfCommand(), a.roamCommand()} {
		ncli.CollectionFlags(query.Flags(), &a.collectFirst, &a.maxAge)
		root.AddCommand(query)
	}
	collect := a.collectCommand()
	ncli.CollectionFlags(collect.Flags(), nil, &a.maxAge)
	root.AddCommand(collect, a.blockCommand(), a.watchCommand(), a.collectionCommand(), a.snapshotCommand("snapshot"), a.snapshotCommand("cache"))
	groups := map[string]string{
		"locate": groupFind, "client": groupFind, "ap": groupFind, "auth": groupFind, "conflicts": groupFind,
		"summary": groupAnalyze, "health": groupAnalyze, "rf": groupAnalyze, "roam": groupAnalyze,
		"collect": groupCache, "watch": groupCache,
		"block": groupAction,
	}
	for _, c := range root.Commands() {
		if g, ok := groups[c.Name()]; ok {
			c.GroupID = g
		}
	}
	for name, replacement := range map[string]string{
		"find": "wireless locate", "status": "wireless collection status", "kick": "wireless client disconnect plan / apply",
	} {
		root.AddCommand(ncli.RetiredCommand(name, replacement))
	}
	localize(root)
	return root
}

// validate rejects incompatible inputs before opening any evidence source.
func (a *app) validate(cmd *cobra.Command, _ []string) error {
	collecting := a.collectFirst || cmd.Name() == "collect"
	a.requireLiveSource = collecting || cmd.Name() == "watch"
	a.deviceAccess = a.requireLiveSource || cmd.Name() == "apply"
	if a.offline && a.deviceAccess {
		return fmt.Errorf("%w：--offline 不能与采集或执行变更同时使用", ncli.ErrUsage)
	}
	if err := ncli.ValidateCollection(collecting, a.maxAge); err != nil {
		return err
	}
	if a.snapshot != "" && (collecting || cmd.Name() == "watch") {
		return fmt.Errorf("%w：--snapshot 指定已保存的快照，采集请使用目标清单", ncli.ErrUsage)
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return fmt.Errorf("%w：%w", ncli.ErrUsage, err)
	}
	a.selector = sel
	flags := cmd.Flags()
	for _, name := range []string{"limit", "rounds", "days", "top"} {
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
	ix, err := a.index(ctx, clientDimensions...)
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
	if a.cfg != nil {
		return a.cfg, nil
	}
	opts := bootstrap.Options{
		Environment: a.environment, Offline: !a.deviceAccess, Live: a.requireLiveSource, Snapshot: a.snapshot,
		NoSettings: a.noSettings, ConfigPath: a.configPath, EnvPath: a.envPath, Environ: a.env.Environ, Home: a.env.Home,
	}
	if a.env.Configure != nil {
		a.env.Configure(&opts)
	}
	cfg, err := bootstrap.Load(ctx, opts)
	if err != nil {
		return nil, err
	}
	if a.cacheDir != "" {
		cfg.CacheDir = a.cacheDir
		if cfg.Environment != nil {
			cfg.Environment.CacheDir = a.cacheDir
			cfg.CacheDir = filepath.Join(a.cacheDir, "wireless")
		}
	}
	if a.parallel > 0 {
		cfg.Parallel = a.parallel
	}
	a.cfg = cfg
	return cfg, nil
}

// selects applies the same selector grammar to a saved controller as to inventory.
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
