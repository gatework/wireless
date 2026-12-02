package bootstrap

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/expect/record"
	"github.com/gatework/net-connector/transport"

	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
	"github.com/gatework/wireless/internal/workflow"
)

// ErrConfig reports an invalid configuration or credentials file.
var ErrConfig = nbootstrap.ErrConfig

// Options locates the configuration.
type Options struct {
	// Query defers environment credentials until a runtime read needs a device.
	Query bool
	// Current selects the mutable cache for cache management commands.
	Current       bool
	Environment   string
	Offline, Live bool
	Snapshot      string
	NoSettings    bool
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
	Transport transport.Dialer
	Recorder  *record.Recorder
}

// file is the wireless.yml document.
type file struct {
	Environment string                    `yaml:"environment"`
	Snapshot    string                    `yaml:"snapshot"`
	Cache       cacheFile                 `yaml:"cache"`
	Parallel    int                       `yaml:"parallel"`
	Timezone    string                    `yaml:"timezone"`
	Controllers []controllerEntry         `yaml:"controllers"`
	SSH         sshFile                   `yaml:"ssh"`
	Thresholds  yaml.Node                 `yaml:"thresholds"`
	Quality     yaml.Node                 `yaml:"quality"`
	Roaming     yaml.Node                 `yaml:"roaming"`
	HistoryDays int                       `yaml:"history_days"`
	Policy      string                    `yaml:"policy"`
	Journal     string                    `yaml:"journal"`
	Netdisco    *inventory.NetdiscoConfig `yaml:"netdisco"`
	Watch       watchFile                 `yaml:"watch"`
}

// watchFile configures wireless watch: its schedules and where its events
// go.
type watchFile struct {
	Interval time.Duration `yaml:"interval"`
	Sweep    string        `yaml:"sweep"`
	Events   eventsFile    `yaml:"events"`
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

type sshFile struct {
	Port           int           `yaml:"port"`
	HostKeyPolicy  string        `yaml:"host_key_policy"`
	KnownHosts     string        `yaml:"known_hosts"`
	JumpHost       string        `yaml:"jump_host"`
	LoginTimeout   time.Duration `yaml:"login_timeout"`
	CommandTimeout time.Duration `yaml:"command_timeout"`
	ConnectRetries int           `yaml:"connect_retries"`
}

// Config is the resolved configuration.
type Config struct {
	Environment *nbootstrap.Environment
	members     *device.Inventory
	queryPort   ops.Dialer
	transport   transport.Dialer
	recorder    *record.Recorder
	// Path is the configuration file read, or empty when none was found.
	Path string
	// Snapshot is the runtime directory of the selected environment snapshot.
	// It is empty for queries against the active cache.
	Snapshot string
	// SnapshotSet is the inventory-bound manifest used for every fixed read.
	SnapshotSet *snapshot.Set
	// CacheDir is the local capture cache every query reads.
	CacheDir string
	// Cache is the freshness policy of the cache.
	Cache       workflow.Policy
	Parallel    int
	Location    *time.Location
	Controllers []controllerEntry
	SSH         sshFile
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
	document, err := settings.ReadSettings(ctx, o.ConfigPath, o.NoSettings)
	if err != nil {
		return nil, err
	}
	var f file
	c := &Config{Models: diagnose.DefaultOptions(), Path: document.Path, transport: o.Transport, recorder: o.Recorder}
	if document.Path != "" {
		if err := nbootstrap.DecodeYAML(document.Body, &f); err != nil {
			return nil, fmt.Errorf("bootstrap: %s: %w", document.Path, err)
		}
	}
	profile, err := settings.ReadEnvironment(ctx, o.Environment, f.Environment)
	if err != nil {
		return nil, err
	}
	c.Environment = profile
	if profile != nil {
		profile.SSH.LoginTimeout = durationOr(profile.SSH.LoginTimeout, 30*time.Second)
		profile.SSH.CommandTimeout = durationOr(profile.SSH.CommandTimeout, 5*time.Minute)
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
	if !pinned && !o.Offline && (o.Live || f.Cache.Refresh != string(workflow.ModeOffline)) {
		if o.Query && c.useEnvironmentPort() {
			c.queryPort = queryEnvironmentPort(settings, *profile, c.Path, o)
		} else {
			c.env, err = settings.LoadCredentials(ctx, c.Path, o.EnvPath, o.NoSettings)
			if err != nil {
				return nil, err
			}
		}
	}
	name := ""
	if profile != nil {
		name = profile.Name
	}
	if err := c.apply(f, o.Home, settings.ToolDir(name)); err != nil {
		return nil, err
	}
	if profile != nil {
		ssh := profile.SSH
		c.SSH = sshFile{Port: ssh.Port, HostKeyPolicy: ssh.HostKeyPolicy, KnownHosts: ssh.KnownHosts, JumpHost: ssh.Jump, LoginTimeout: ssh.LoginTimeout, CommandTimeout: ssh.CommandTimeout, ConnectRetries: ssh.ConnectRetries}
	}
	if useDefaultSnapshot {
		id := cmp.Or(o.Snapshot, c.env["WIRELESS_SNAPSHOT"], f.Snapshot)
		if err := c.pinSnapshot(ctx, id); err != nil {
			return nil, err
		}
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
	if set.Manifest.Kind != "runtime" {
		return fmt.Errorf("%w: wireless requires runtime observations", ErrConfig)
	}
	c.SnapshotSet = set
	c.Snapshot = set.RuntimeDir()
	c.Cache.Mode = workflow.ModeOffline
	return nil
}

func (c *Config) apply(f file, home, data string) error {
	yamlPath := func(p string) string {
		return nbootstrap.ResolvePath(p, filepath.Dir(c.Path), home)
	}
	c.CacheDir = firstNonEmpty(nbootstrap.ResolvePath(c.env["WIRELESS_CACHE"], ".", home), yamlPath(f.Cache.Dir), filepath.Join(data, "cache"))
	policy, err := cachePolicy(f.Cache)
	if err != nil {
		return err
	}
	c.Cache = policy
	c.Parallel = f.Parallel
	if c.Parallel <= 0 {
		c.Parallel = 8
	}
	c.Location = time.Local
	if f.Timezone != "" {
		loc, err := time.LoadLocation(f.Timezone)
		if err != nil {
			return fmt.Errorf("%w: timezone %q", ErrConfig, f.Timezone)
		}
		c.Location = loc
	}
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
		if err := overlay.node.Decode(overlay.into); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrConfig, overlay.name, err)
		}
	}
	if _, err := diagnose.New(c.Models); err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	c.History = time.Duration(max(f.HistoryDays, 0)) * 24 * time.Hour
	c.Controllers, c.SSH = f.Controllers, f.SSH
	c.SSH.KnownHosts = yamlPath(f.SSH.KnownHosts)
	c.PolicyPath = yamlPath(f.Policy)
	c.JournalDir = firstNonEmpty(yamlPath(f.Journal), filepath.Join(data, "actions"))
	c.netdisco = f.Netdisco
	if c.netdisco != nil {
		c.netdisco.CacheDirectory = yamlPath(c.netdisco.CacheDirectory)
		c.netdisco.DBSSLRootCert = yamlPath(c.netdisco.DBSSLRootCert)
	}
	c.DataDir = data
	w, err := watchConfig(f.Watch, c.Location, data, yamlPath)
	if err != nil {
		return err
	}
	c.Watch = w
	return nil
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

// ValidateSettings checks the wireless YAML schema without opening resources.
func ValidateSettings(body []byte) error {
	var f file
	return nbootstrap.DecodeYAML(body, &f)
}
