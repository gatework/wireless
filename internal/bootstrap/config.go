package bootstrap

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/net-connector/transport"

	"github.com/gatework/netops/v2/batch"
	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/governance"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/notify"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/trend"
	"github.com/gatework/wireless/vendors/h3c"
)

// ErrConfig reports an invalid configuration or credentials file.
var ErrConfig = nbootstrap.ErrConfig

// Options locates the configuration.
type Options struct {
	// Query defers environment credentials until a runtime read needs a device.
	Query bool
	// Reuse permits a bounded read before device credentials are needed.
	Reuse bool
	// Current selects the mutable cache for cache management commands.
	Current     bool
	Environment string
	// OperatorEnvironment pins a linked invocation to its serving environment.
	OperatorEnvironment string
	Offline, Live       bool
	Snapshot            string
	NoSettings          bool
	// ConfigPath is an explicit wireless.yml; empty means discovery.
	ConfigPath string
	// EnvPath is an explicit credentials file; empty means the .env next
	// to the configuration, if any.
	EnvPath string
	// Environ is the process environment, as os.Environ returns it.
	Environ []string
	// Home is the user's home directory, for "~" and default locations.
	Home string
	// Transport and Recorder override the controller stream and session recording.
	Transport        transport.Dialer
	Recorder         sessionRecorder
	DisableRecording bool
}

// file is the wireless.yml document.
type file struct {
	Changes struct {
		MaxControllers int      `yaml:"max_controllers"`
		RequireTicket  bool     `yaml:"require_ticket"`
		Windows        []string `yaml:"windows"`
	} `yaml:"changes"`
	Environment string                    `yaml:"environment"`
	Snapshot    string                    `yaml:"snapshot"`
	Cache       cacheFile                 `yaml:"cache"`
	Parallel    int                       `yaml:"parallel"`
	Timezone    string                    `yaml:"timezone"`
	Controllers []controllerEntry         `yaml:"controllers"`
	SSH         yaml.Node                 `yaml:"ssh"`
	Thresholds  yaml.Node                 `yaml:"thresholds"`
	Quality     yaml.Node                 `yaml:"quality"`
	Roaming     yaml.Node                 `yaml:"roaming"`
	HistoryDays int                       `yaml:"history_days"`
	Policy      string                    `yaml:"policy"`
	Journal     string                    `yaml:"journal"`
	Netdisco    *inventory.NetdiscoConfig `yaml:"netdisco"`
	Trend       struct {
		Sites []trend.SiteMapping `yaml:"sites"`
	} `yaml:"trend"`
	Watch watchFile `yaml:"watch"`
}

// watchFile configures wireless watch: its schedules and where its events
// go.
type watchFile struct {
	Interval     time.Duration `yaml:"interval"`
	Sweep        string        `yaml:"sweep"`
	SweepTimeout time.Duration `yaml:"sweep_timeout"`
	Events       eventsFile    `yaml:"events"`
}

type eventsFile struct {
	File        string `yaml:"file"`
	Webhook     string `yaml:"webhook"`
	MinSeverity string `yaml:"min_severity"`
}

type cacheFile struct {
	Dir        string                   `yaml:"dir"`
	Refresh    string                   `yaml:"refresh"`
	Timeout    time.Duration            `yaml:"timeout"`
	RetryAfter time.Duration            `yaml:"retry_after"`
	TTL        map[string]time.Duration `yaml:"ttl"`
}

type controllerEntry struct {
	ID     string            `yaml:"id"`
	Site   string            `yaml:"site"`
	Role   string            `yaml:"role"`
	Model  string            `yaml:"model"`
	Labels map[string]string `yaml:"labels"`
	Host   string            `yaml:"host"`
	Name   string            `yaml:"name"`
}

// Config is the resolved configuration.
type Config struct {
	Sources          Sources
	StationPolicy    governance.Policy
	source           Options
	Environment      *nbootstrap.Environment
	bound            bool
	members          *device.Inventory
	queryPort        ops.Dialer
	transport        transport.Dialer
	recorder         sessionRecorder
	disableRecording bool
	home             string
	// Path is the configuration file read, or empty when none was found.
	Path string
	// Snapshot is the runtime directory of the selected environment snapshot.
	// It is empty for queries against the active cache.
	Snapshot string
	// SnapshotSet is the inventory-bound manifest used for every fixed read.
	SnapshotSet *snapshot.Set
	// CacheDir stores private sightings and standalone captures. A named
	// environment keeps its runtime captures in Environment.CacheDir.
	CacheDir string
	// Cache is the freshness policy of the cache.
	Cache       workflow.Policy
	Parallel    int
	Location    *time.Location
	Controllers []device.Device
	Sites       trend.Sites
	SSH         nbootstrap.SSHSettings
	// Models holds the diagnosis thresholds, quality profile and roaming
	// parameters, each the defaults overlaid by wireless.yml.
	Models diagnose.Options
	// History is how long station sightings are kept.
	History    time.Duration
	PolicyPath string
	JournalDir string
	// DataDir holds the tool's own data: run history and the event log.
	DataDir string
	// Watch configures wireless watch.
	Watch    Watch
	netdisco *inventory.NetdiscoConfig
	env      map[string]string
}

// Load reads the configuration and credentials. A missing configuration
// file is not an error when it was discovered rather than named.
func Load(ctx context.Context, o Options) (*Config, error) {
	process := nbootstrap.Environ(o.Environ)
	settings := nbootstrap.Env{App: "wireless", Environ: process, Home: o.Home}
	f, doc, profile, err := o.readSettings(ctx, settings)
	if err != nil {
		return nil, err
	}
	c := &Config{source: o, Path: doc.Path, transport: o.Transport, recorder: o.Recorder, disableRecording: o.DisableRecording, home: o.Home, bound: o.OperatorEnvironment != ""}
	c.Environment = profile
	if profile != nil {
		c.SSH = profile.SSH
		c.members, err = inventory.ReadFile(ctx, profile.Inventory)
		if err != nil {
			return nil, err
		}
		o.EnvPath = cmp.Or(o.EnvPath, profile.EnvFile)
	}
	c.env = process
	if o.Snapshot != "" && (o.Live || o.Current) {
		return nil, fmt.Errorf("%w: --snapshot conflicts with live or mutable cache operations", ErrConfig)
	}
	useDefaultSnapshot := !o.Live && !o.Current
	pinned := useDefaultSnapshot && cmp.Or(o.Snapshot, process["WIRELESS_SNAPSHOT"], f.Snapshot) != ""
	online := !pinned && !o.Offline && (o.Live || f.Cache.Refresh != string(workflow.ModeOffline))
	// Dynamic discovery needs Netdisco credentials to identify the targets.
	lazy := online && (o.Query || o.Reuse) && (profile != nil || f.Netdisco == nil)
	if online && !lazy {
		c.env, err = settings.LoadCredentials(ctx, c.Path, o.EnvPath, o.NoSettings)
		if err != nil {
			return nil, err
		}
	}
	name := o.OperatorEnvironment
	if profile != nil {
		name = profile.Name
	}
	if err := c.apply(f, o.Home, settings.ToolDir(name), process["WIRELESS_CACHE"]); err != nil {
		return nil, err
	}
	if profile != nil {
		profile.SSH = c.SSH
	}
	if useDefaultSnapshot {
		id := cmp.Or(o.Snapshot, process["WIRELESS_SNAPSHOT"], f.Snapshot)
		if err := c.pinSnapshot(ctx, id); err != nil {
			return nil, err
		}
	}
	c.resolveSources(doc, process, f)
	if lazy {
		c.queryPort = lazyDialer(c, settings, o)
	}
	return c, nil
}

// Env returns one variable of the merged environment: the process
// environment over the credentials file.
func (c *Config) Env(name string) string { return c.env[name] }

func (c *Config) pinSnapshot(ctx context.Context, id string) error {
	if id == "" {
		return nil
	}
	if c.Environment == nil {
		return fmt.Errorf("%w: --snapshot requires an environment", ErrConfig)
	}
	set, err := snapshot.OpenBoundSet(ctx, c.Environment.CacheDir, c.Environment.Name, id, c.members)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	if !c.AcceptsSnapshot(set) {
		return fmt.Errorf("%w: wireless requires runtime observations from the selected wireless inventory", ErrConfig)
	}
	c.SnapshotSet = set
	c.Snapshot = set.RuntimeDir()
	c.Cache.Mode = workflow.ModeOffline
	return nil
}

func (c *Config) apply(f file, home, data, cacheOverride string) error {
	if err := f.validateLimits(); err != nil {
		return err
	}
	controllers, err := staticControllers(f.Controllers)
	if err != nil {
		return err
	}
	c.Controllers = controllers.Select(device.Selector{})
	if c.Environment == nil && len(c.Controllers) > 0 && f.Netdisco == nil {
		c.members = controllers
	}
	c.Sites, err = trend.NewSites(f.Trend.Sites)
	if err != nil {
		return fmt.Errorf("%w: trend.sites: %w", ErrConfig, err)
	}
	yamlPath := func(p string) string {
		return nbootstrap.ResolvePath(p, filepath.Dir(c.Path), home)
	}
	// Loading device credentials is optional and lazy. It must never change
	// which evidence a query reads or which cache a collector updates.
	if cacheOverride != "" && !validPath(cacheOverride) {
		return fmt.Errorf("%w: invalid WIRELESS_CACHE", ErrConfig)
	}
	custom := firstNonEmpty(nbootstrap.ResolvePath(cacheOverride, ".", home), yamlPath(f.Cache.Dir))
	c.CacheDir = firstNonEmpty(DataPath(custom), filepath.Join(data, "cache"))
	policy, err := cachePolicy(f.Cache)
	if err != nil {
		return err
	}
	c.Cache = policy
	c.Parallel = cmp.Or(f.Parallel, 8)
	c.Location = time.Local
	if f.Timezone != "" {
		loc, err := time.LoadLocation(f.Timezone)
		if err != nil {
			return fmt.Errorf("%w: timezone %q", ErrConfig, f.Timezone)
		}
		c.Location = loc
	}
	if err := c.applyStationPolicy(f); err != nil {
		return err
	}
	if err := c.applyModels(f); err != nil {
		return err
	}
	c.History = time.Duration(f.HistoryDays) * 24 * time.Hour
	if err := c.applySSH(f.SSH, yamlPath); err != nil {
		return err
	}
	c.PolicyPath = yamlPath(f.Policy)
	c.JournalDir = firstNonEmpty(DataPath(yamlPath(f.Journal)), filepath.Join(data, "actions"))
	if err := c.configureNetdisco(f.Netdisco, yamlPath); err != nil {
		return err
	}
	c.DataDir = data
	w, err := watchConfig(f.Watch, c.Location, data, yamlPath)
	if err != nil {
		return err
	}
	if w.Webhook != "" {
		if _, err := notify.NewWebhook(notify.WebhookOptions{URL: w.Webhook}); err != nil {
			return fmt.Errorf("%w: watch.events.webhook: %w", ErrConfig, err)
		}
	}
	c.Watch = w
	return nil
}

func (c *Config) configureNetdisco(cfg *inventory.NetdiscoConfig, yamlPath func(string) string) error {
	if cfg == nil {
		return nil
	}
	nd := *cfg
	if nd.CacheMode == string(inventory.CacheOnly) && nd.CacheDirectory == "" {
		return fmt.Errorf("%w: netdisco.cache_mode only requires netdisco.cache_directory", ErrConfig)
	}
	for _, path := range []string{nd.CacheDirectory, nd.DBSSLRootCert} {
		if path != "" && !validPath(path) {
			return fmt.Errorf("%w: invalid netdisco path", ErrConfig)
		}
	}
	if slices.ContainsFunc(nd.Platforms, func(p string) bool { return p != h3c.Platform }) {
		return fmt.Errorf("%w: netdisco.platforms supports only %s", ErrConfig, h3c.Platform)
	}
	if nd.Source == "" || nd.Source == inventory.NetdiscoHTTP {
		// The URL may be supplied via ND_URL at runtime. Validate all
		// other fields without persisting a substitute in the config.
		nd.URL = cmp.Or(nd.URL, c.env["ND_URL"], "https://netdisco.invalid")
	}
	if err := validateNetdisco(nd); err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	nd.URL = cfg.URL
	nd.CacheDirectory = DataPath(yamlPath(cfg.CacheDirectory))
	nd.DBSSLRootCert = yamlPath(cfg.DBSSLRootCert)
	c.netdisco = &nd
	return nil
}

func (c *Config) applyModels(f file) error {
	c.Models = diagnose.DefaultOptions()
	for _, overlay := range []struct {
		name string
		node yaml.Node
		into any
	}{
		{"thresholds", f.Thresholds, &c.Models.Thresholds},
		{"quality", f.Quality, &c.Models.Quality},
		{"roaming", f.Roaming, &c.Models.Roaming},
	} {
		if overlay.node.IsZero() {
			continue
		}
		body, err := yaml.Marshal(overlay.node)
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrConfig, overlay.name, err)
		}
		if err := nbootstrap.DecodeYAML(body, overlay.into); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrConfig, overlay.name, err)
		}
	}
	if _, err := diagnose.New(c.Models); err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return nil
}

func (f file) validateLimits() error {
	const maxDays = math.MaxInt64 / int64(24*time.Hour)
	switch {
	case f.Parallel < 0 || f.Parallel > batch.MaxWorkers:
		return fmt.Errorf("%w: parallel must be between 0 and %d", ErrConfig, batch.MaxWorkers)
	case f.HistoryDays < 0 || int64(f.HistoryDays) > maxDays:
		return fmt.Errorf("%w: history_days must be between 0 and %d", ErrConfig, maxDays)
	case f.Cache.Timeout < 0 || f.Cache.RetryAfter < 0:
		return fmt.Errorf("%w: cache.timeout and cache.retry_after must be non-negative", ErrConfig)
	}
	for _, path := range []string{f.Cache.Dir, f.Policy, f.Journal, f.Watch.Events.File} {
		if path != "" && !validPath(path) {
			return fmt.Errorf("%w: invalid settings path", ErrConfig)
		}
	}
	return nil
}

// Reject duplicate IDs or addresses before a partial inventory could be
// mistaken for the operator's complete controller selection.
func staticControllers(entries []controllerEntry) (*device.Inventory, error) {
	static := make([]device.Device, 0, len(entries))
	for _, e := range entries {
		addr, err := netip.ParseAddr(e.Host)
		if err != nil {
			return nil, fmt.Errorf("%w: controller %q", ErrConfig, e.Host)
		}
		static = append(static, device.Device{
			ID: e.ID, Name: e.Name, Mgmt: addr, Platform: h3c.Platform,
			Site: e.Site, Role: e.Role, Model: e.Model, Labels: e.Labels,
		})
	}
	inv, report := device.New(static)
	if len(report.Rejected) != 0 {
		r := report.Rejected[0]
		return nil, fmt.Errorf("%w: controllers[%d]: %s", ErrConfig, r.Index, r.Reason)
	}
	return inv, nil
}

// cachePolicy overlays the cache section on the default policy.
func cachePolicy(f cacheFile) (workflow.Policy, error) {
	p := workflow.DefaultPolicy()
	if f.Refresh != "" {
		p.Mode = workflow.Mode(f.Refresh)
	}
	if f.Timeout > 0 {
		p.Timeout = f.Timeout
	}
	if f.RetryAfter > 0 {
		p.RetryAfter = f.RetryAfter
	}
	known := wireless.Dimensions()
	for name, ttl := range f.TTL {
		d := evidence.Dimension(name)
		if !slices.Contains(known, d) {
			return p, fmt.Errorf("%w: cache.ttl: unknown dimension %q", ErrConfig, name)
		}
		p.TTL[d] = ttl
	}
	if err := p.Validate(); err != nil {
		return p, fmt.Errorf("%w: cache: %w", ErrConfig, err)
	}
	return p, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// ValidateSettings checks the same defaults and invariants as Load without
// opening an inventory, credential file, cache or device session.
func ValidateSettings(body []byte) error {
	var f file
	if err := nbootstrap.DecodeYAML(body, &f); err != nil {
		return err
	}
	var c Config
	return c.apply(f, "", "", "")
}

func lazyDialer(c *Config, settings nbootstrap.Env, o Options) ops.Dialer {
	if c.transport != nil || c.recorder != nil || c.disableRecording {
		return &overridePort{config: *c, settings: settings, options: o}
	}
	resolved := nbootstrap.Environment{SSH: c.SSH}
	if c.Environment != nil {
		resolved = *c.Environment
	}
	resolved.EnvFile = o.EnvPath
	return environmentPort(settings, resolved, c.Path, o.NoSettings)
}

func (c *Config) applyStationPolicy(f file) error {
	c.StationPolicy = governance.Policy{RequireTicket: f.Changes.RequireTicket, MaxDevices: map[governance.Class]int{governance.ClassNormal: cmp.Or(f.Changes.MaxControllers, workflow.DefaultControllerLimit)}}
	for _, spec := range f.Changes.Windows {
		w, err := governance.ParseWindow(spec, c.Location)
		if err != nil {
			return fmt.Errorf("%w: changes.windows: %w", ErrConfig, err)
		}
		c.StationPolicy.Windows = append(c.StationPolicy.Windows, w)
	}
	if err := c.StationPolicy.Validate(); err != nil {
		return fmt.Errorf("%w: changes: %w", ErrConfig, err)
	}
	return nil
}

func (c *Config) applySSH(node yaml.Node, yamlPath func(string) string) error {
	// Overlay only fields supplied by the tool, including explicit zero retries.
	if !node.IsZero() {
		body, err := yaml.Marshal(node)
		if err != nil {
			return fmt.Errorf("%w: ssh: %w", ErrConfig, err)
		}
		if err := nbootstrap.DecodeYAML(body, &c.SSH); err != nil {
			return err
		}
		c.SSH.KnownHosts = yamlPath(c.SSH.KnownHosts)
	}
	if err := c.SSH.Validate(); err != nil {
		return err
	}
	c.SSH.LoginTimeout = durationOr(c.SSH.LoginTimeout, 30*time.Second)
	c.SSH.CommandTimeout = durationOr(c.SSH.CommandTimeout, 5*time.Minute)
	return nil
}
