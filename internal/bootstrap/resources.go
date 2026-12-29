package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	ncbootstrap "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"

	"github.com/gatework/net-connector/transport"
	"github.com/gatework/net-connector/transport/ssh"
	"github.com/gatework/net-connector/vendors"

	"github.com/gatework/netops/v2/assess"
	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/credential"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless/adapter/sightings"
	"github.com/gatework/wireless/diagnose"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

// ErrOffline reports a device connection requested in offline mode.
var ErrOffline = errors.New("bootstrap: offline mode prevents device connections")

// ErrCredentials reports missing device credentials.
var ErrCredentials = errors.New("bootstrap: device username and password required (NC_H3C_WIRELESS_USERNAME/PASSWORD or NC_DEVICE_USERNAME/PASSWORD)")

// ErrNoTargets reports that no controller matched.
var ErrNoTargets = errors.New("bootstrap: no controllers configured or selected")

// RequestLimits shares connection admission across independent job requests.
type RequestLimits = ncbootstrap.ServiceLimits

// LocalRequest bounds one foreground command while preserving caller limits.
func LocalRequest(ctx context.Context) (context.Context, error) {
	var limits RequestLimits
	return limits.Local(ctx)
}

// CollectionRequest checks file capacity for every collection. Linked calls
// and watch rounds already carry their own connection and output limits.
func CollectionRequest(ctx context.Context, workers int, foreground bool) (context.Context, error) {
	if err := nbootstrap.PrepareFileLimit(ctx, workers); err != nil {
		return nil, err
	}
	if !foreground {
		return ctx, nil
	}
	return ncbootstrap.LocalCollection(ctx, workers)
}

// BeginRead admits a live query into the same local device limits as a
// collection. Pinned evidence and cache-only reads never create a job.
func (c *Config) BeginRead(ctx context.Context) (context.Context, func(), error) {
	if c.Cache.Mode == workflow.ModeOffline || c.Snapshot != "" {
		return ctx, func() {}, ctx.Err()
	}
	return nbootstrap.BeginCollection(ctx, c.Environment, "wireless", "wireless", c.Parallel)
}

// Vendor returns the H3C vendor in the configured time zone.
func (c *Config) Vendor() *h3c.Vendor { return h3c.New(h3c.Options{Location: c.Location}) }

// AllowsProbe applies the active driver's read policy before an optional
// command derived from device output is batched with independent probes.
func AllowsProbe(platform, command string) bool {
	drv, err := vendors.Builtin().Lookup(platform)
	return err == nil && connector.ReadOnly(drv, command)
}

// Store opens the local capture cache.
func (c *Config) Store() (*snapshot.Store, error) {
	s, err := snapshot.Open(c.CacheDir)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	return s, nil
}

// RuntimeStore opens the capture cache used by a selected set of controllers.
func (c *Config) RuntimeStore(targets []device.Device) (workflow.Store, error) {
	if c.Environment == nil {
		if c.Cache.Mode == workflow.ModeOffline {
			st, err := snapshot.OpenExisting(c.CacheDir)
			if errors.Is(err, os.ErrNotExist) {
				// The environment has no observations for any selected controller yet.
				inv, _ := device.New(targets)
				return snapshot.NewFleet(c.CacheDir, inv), nil
			}
			return st, err
		}
		return c.Store()
	}
	inv, _ := device.New(targets)
	return snapshot.NewFleet(c.Environment.CacheDir, inv), nil
}

func (c *Config) sightingsDir() string {
	return filepath.Join(c.paths.Observations(), "sightings")
}

// Sightings returns the persistent station location journal.
func (c *Config) Sightings() *sightings.Journal {
	if c.paths != nil {
		return sightings.OpenDir(c.sightingsDir(), c.History, nil)
	}
	return sightings.Open(c.CacheDir, c.History, nil)
}

// Diagnoser returns the station diagnoser.
func (c *Config) Diagnoser() (*diagnose.Diagnoser, error) {
	d, err := diagnose.New(c.Models)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	return d, nil
}

// Inspector returns the health inspector under the configured policy.
func (c *Config) Inspector(ctx context.Context) (*health.Inspector, error) {
	var policy assess.Policy
	if c.PolicyPath != "" {
		data, _, err := nbootstrap.ReadFile(ctx, c.PolicyPath, false)
		if err != nil {
			return nil, fmt.Errorf("bootstrap: policy %s: %w", c.PolicyPath, err)
		}
		if policy, err = assess.DecodePolicy(data); err != nil {
			return nil, fmt.Errorf("bootstrap: policy %s: %w", c.PolicyPath, err)
		}
	}
	in, err := health.New(policy, c.Vendor(), health.Options{Quality: c.Models.Quality, Roaming: c.Models.Roaming})
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	return in, nil
}

// credentials maps the environment to device credentials.
func (c *Config) credentials() credential.Provider { return credential.Env{Environ: c.env} }

// HasCredentials reports whether device credentials are configured, so
// that queries can refresh the cache.
func (c *Config) HasCredentials(ctx context.Context) bool {
	_, err := c.credentials().Lookup(ctx, device.Device{Platform: h3c.Platform})
	return err == nil
}

// Redactor masks the configured secrets in journaled commands.
func (c *Config) Redactor(ctx context.Context) secret.Redactor {
	creds, _ := c.credentials().Lookup(ctx, device.Device{Platform: h3c.Platform})
	return secret.NewRedactor(4, creds.Secrets()...)
}

// The shared environment port owns lazy credential loading and recording
// for ordinary profile sessions. Explicit session overrides use the resolved
// profile settings and the same connector as statically configured controllers.
func (c *Config) useEnvironmentPort() bool {
	return c.Environment != nil && c.transport == nil && c.recorder == nil && !c.disableRecording
}

// Dialer returns the device port: the net-connector dialer with
// credentials and SSH settings. Host keys are checked strictly unless
// configured otherwise.
func (c *Config) Dialer(ctx context.Context) (ops.Dialer, error) {
	if c.bound && c.Environment == nil {
		return nil, errInventory
	}
	if c.Cache.Mode == workflow.ModeOffline {
		return nil, ErrOffline
	}
	if c.queryPort != nil {
		return c.queryPort, nil
	}
	if _, err := c.credentials().Lookup(ctx, device.Device{Platform: h3c.Platform}); err != nil {
		if errors.Is(err, credential.ErrNotFound) {
			return nil, errors.Join(ErrCredentials, err)
		}
		return nil, err
	}
	if c.useEnvironmentPort() {
		// Explicit operations already resolved the settings and credentials.
		profile := *c.Environment
		profile.EnvFile = ""
		return environmentPort(nbootstrap.Env{App: "wireless", Home: c.home, Environ: c.env}, profile, "", true), nil
	}
	var recorder sessionRecorder
	if !c.disableRecording {
		var err error
		recorder, err = c.sessionRecorder()
		if err != nil {
			return nil, err
		}
	}
	session := connector.Options{
		Port:     c.SSH.Port,
		Timeout:  durationOr(c.SSH.CommandTimeout, 5*time.Minute),
		Recorder: recorder,
		// Large controllers print tens of megabytes of client detail.
		MaxOutput: 64 << 20,
	}
	if c.transport != nil {
		session.TransportFor = func(device.Device) transport.Dialer { return c.transport }
	}
	options := ssh.Options{
		KnownHosts: c.SSH.KnownHosts,
		HostKeys:   ssh.Policy(c.SSH.HostKeyPolicy),
		Jump:       c.SSH.Jump,
		Timeout:    durationOr(c.SSH.LoginTimeout, 30*time.Second),
	}
	if c.Environment != nil {
		options.Legacy = c.Environment.SSH.Legacy
	}
	d, err := ncbootstrap.SSH(options, c.SSH.ConnectRetries, session, c.env)
	if err != nil {
		return nil, fmt.Errorf("%w: ssh: %w", ErrConfig, err)
	}
	return d.Port(), nil
}

// Targets returns the controllers to visit: the configured list plus the
// Netdisco inventory when configured, filtered by selectors (an address, a
// prefix, a name fragment or any device selector term; several selectors
// add up).
func (c *Config) Targets(ctx context.Context, selectors []string) ([]device.Device, error) {
	sel, err := device.ParseSelector(selectors...)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return c.SelectTargets(ctx, sel)
}

// EmptyInventory distinguishes a loaded, empty environment from a selection
// that excluded all controllers in a non-empty or unavailable inventory.
func (c *Config) EmptyInventory() bool {
	return c.Environment != nil && c.members != nil && c.members.Len() == 0
}

// SelectTargets resolves controllers using a parsed inventory selector.
func (c *Config) SelectTargets(ctx context.Context, sel device.Selector) ([]device.Device, error) {
	if c.Environment != nil {
		controllers := slices.DeleteFunc(c.members.Select(sel), func(d device.Device) bool { return d.Platform != h3c.Platform })
		if len(controllers) == 0 {
			return nil, ErrNoTargets
		}
		return controllers, nil
	}
	if c.bound {
		return nil, errInventory
	}
	inv, validation := device.New(c.Controllers)
	if len(validation.Rejected) != 0 {
		return nil, fmt.Errorf("%w: rejected %d configured controllers", ErrConfig, len(validation.Rejected))
	}
	if c.netdisco != nil && c.Cache.Mode != workflow.ModeOffline {
		// Validate the dynamic source separately. Load's final validation
		// covers only the last source when static overrides are also present.
		discovered, reports, validation, err := inventory.Load(ctx, c.netdiscoSource())
		if err != nil {
			return nil, fmt.Errorf("bootstrap: inventory: %w", err)
		}
		if len(reports) != 1 || reports[0].Stale {
			return nil, failure.New(failure.CodeDrifted, "bootstrap: Netdisco inventory").Because("stale_inventory")
		}
		if n := len(validation.Rejected) + reports[0].Dropped[inventory.DropInvalidAddress]; n != 0 {
			return nil, fmt.Errorf("%w: Netdisco rejected %d controller identities", ErrConfig, n)
		}
		inv = discovered.Merge(inv)
	}
	out := slices.DeleteFunc(inv.Select(sel), func(d device.Device) bool { return d.Platform != h3c.Platform })
	if len(out) == 0 {
		return nil, ErrNoTargets
	}
	return out, nil
}

// DynamicInventory reports whether an offline preview omits discovery.
func (c *Config) DynamicInventory() bool {
	return c.Environment == nil && c.netdisco != nil
}

func validateNetdisco(cfg inventory.NetdiscoConfig) error {
	return (inventory.Netdisco{Config: cfg, Classifier: vendors.Builtin()}).Validate()
}

func (c *Config) netdiscoSource() inventory.Netdisco {
	nd := *c.netdisco
	nd.URL = firstNonEmpty(nd.URL, c.env["ND_URL"])
	if len(nd.Platforms) == 0 {
		nd.Platforms = []string{h3c.Platform}
	}
	return inventory.Netdisco{Config: nd, Classifier: vendors.Builtin(), Credentials: inventory.NetdiscoCredentials{
		Username: c.env["ND_USERNAME"], Password: secret.New(c.env["ND_PASSWORD"]), APIKey: secret.New(c.env["ND_API_KEY"]),
		DBHost: c.env["ND_DB_HOST"], DBName: c.env["ND_DB_NAME"], DBUser: c.env["ND_DB_USER"], DBPassword: secret.New(c.env["ND_DB_PASS"]),
	}}
}

func durationOr(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// overridePort provides lazy access for injected transports and session recorders.
// Production sessions use net-connector's EnvironmentPort directly.
type overridePort struct {
	config   Config
	options  Options
	settings nbootstrap.Env
	mu       sync.Mutex
	port     ops.Dialer
}

func (p *overridePort) CheckCredentials(ctx context.Context, d device.Device) error {
	port, err := p.resolve(ctx)
	if err != nil {
		return err
	}
	return port.CheckCredentials(ctx, d)
}

func (p *overridePort) Open(ctx context.Context, d device.Device, run func(context.Context, ops.Session) error) (error, error) {
	port, err := p.resolve(ctx)
	if err != nil {
		return err, nil
	}
	return port.Open(ctx, d, run)
}

func (p *overridePort) resolve(ctx context.Context) (ops.Dialer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.port != nil {
		return p.port, nil
	}
	cfg := p.config
	env, err := p.settings.LoadCredentials(ctx, cfg.Path, p.options.EnvPath, p.settings.SkipCredentialDiscovery(p.options.NoSettings))
	if err != nil {
		code := failure.CodeInvalid
		if errors.Is(err, os.ErrNotExist) {
			code = failure.CodeNoCreds
		}
		return nil, failure.Wrap(code, "load controller credentials", err)
	}
	cfg.env = env
	p.port, err = cfg.Dialer(ctx)
	return p.port, err
}

// ConfigurationDialer delegates the one retry to the collector so every
// connection attempt gets its own batch and the same transport settings.
func (c *Config) ConfigurationDialer(ctx context.Context) (ops.Dialer, error) {
	single := *c
	single.SSH.ConnectRetries = 0
	if c.Environment != nil {
		profile := *c.Environment
		profile.SSH.ConnectRetries = 0
		single.Environment = &profile
	}
	return single.Dialer(ctx)
}
