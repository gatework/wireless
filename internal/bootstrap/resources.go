package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/transport/ssh"
	"github.com/gatework/net-connector/vendors"

	"github.com/gatework/netops/assess"
	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/credential"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/secret"
	"github.com/gatework/netops/store/journal"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/wireless/adapter/sightings"
	"github.com/gatework/wireless/diagnose"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/vendors/h3c"
)

// ErrOffline reports a device connection requested in offline mode.
var ErrOffline = errors.New("bootstrap: offline mode prevents device connections")

// ErrCredentials reports missing device credentials.
var ErrCredentials = errors.New("bootstrap: device username and password required (NC_H3C_WIRELESS_USERNAME/PASSWORD or NC_DEVICE_USERNAME/PASSWORD)")

// ErrNoTargets reports that no controller matched.
var ErrNoTargets = errors.New("bootstrap: no controllers configured or selected")

// Vendor returns the H3C vendor in the configured time zone.
func (c *Config) Vendor() *h3c.Vendor { return h3c.New(h3c.Options{Location: c.Location}) }

// Store opens the local capture cache.
func (c *Config) Store() (*snapshot.Store, error) {
	if c.CacheDir == "" {
		return nil, fmt.Errorf("%w: 请指定采集目录 --collection-dir 或设置 GATEWORK_COLLECTIONS_DIR", ErrConfig)
	}
	s, err := snapshot.Open(c.CacheDir)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	return s, nil
}

// Fleet addresses controller evidence by its inventory identity in the environment.
func (c *Config) Fleet(sel device.Selector) *snapshot.Fleet {
	members := c.members
	if !sel.Empty() {
		members, _ = device.New(members.Select(sel))
	}
	return snapshot.NewFleet(c.Environment.CacheDir, members)
}

// CollectionDir is the root that contains this collection's captures and receipts.
func (c *Config) CollectionDir() string {
	if c.Environment != nil {
		return c.Environment.CacheDir
	}
	return c.CacheDir
}

// RuntimeStore opens the writable store for a collection.
func (c *Config) RuntimeStore() (ops.Snapshots, error) {
	if c.Environment != nil {
		return c.Fleet(device.Selector{}), nil
	}
	return c.Store()
}

// Sightings returns the station journal of the writable collection.
func (c *Config) Sightings() *sightings.Journal { return sightings.Open(c.CacheDir, c.History, nil) }

// SavedSightings reads sightings belonging to the selected snapshot or working collection.
func (c *Config) SavedSightings() *sightings.Journal {
	return sightings.Open(firstNonEmpty(c.Snapshot, c.CacheDir), c.History, nil)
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

// HasCredentials reports whether device credentials are configured.
func (c *Config) HasCredentials(ctx context.Context) bool {
	_, err := c.credentials().Lookup(ctx, device.Device{Platform: h3c.Platform})
	return err == nil
}

// Redactor masks the configured secrets in journaled commands.
func (c *Config) Redactor(ctx context.Context) secret.Redactor {
	creds, _ := c.credentials().Lookup(ctx, device.Device{Platform: h3c.Platform})
	return secret.NewRedactor(4, creds.Secrets()...)
}

// Dialer returns the device port: the net-connector dialer with
// credentials and SSH settings. Host keys are checked strictly unless
// configured otherwise.
func (c *Config) Dialer(ctx context.Context) (ops.Dialer, error) {
	if c.Cache.Mode == cache.ModeOffline {
		return nil, ErrOffline
	}
	if !c.HasCredentials(ctx) {
		return nil, ErrCredentials
	}
	opts := connector.Options{Transport: c.transport, Recorder: c.recorder, Logger: c.logger,
		Registry: vendors.Builtin(), Port: c.SSH.Port, Timeout: durationOr(c.SSH.CommandTimeout, 5*time.Minute),
		// Large controllers print tens of megabytes of client detail.
		MaxOutput: 64 << 20,
	}
	var d *connector.Dialer
	var err error
	if c.transport == nil {
		d, err = ncboot.SSH(ssh.Options{
			KnownHosts: c.SSH.KnownHosts, HostKeys: ssh.Policy(c.SSH.HostKeyPolicy), Jump: c.SSH.JumpHost,
			Legacy: c.Environment != nil && c.Environment.SSH.Legacy, Timeout: durationOr(c.SSH.LoginTimeout, 30*time.Second),
		}, c.SSH.ConnectRetries, opts, c.env)
	} else {
		d, err = connector.NewDialerFromEnv(opts, c.env)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: ssh: %w", ErrConfig, err)
	}
	return d.Port(), nil
}

// Journal opens the change journal of station actions.
func (c *Config) Journal() (*journal.Journal, error) {
	j, err := journal.Open(c.JournalDir, nil)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: journal: %w", err)
	}
	return j, nil
}

// Targets returns selected controllers from settings and the configured inventory.
func (c *Config) Targets(ctx context.Context, sel device.Selector) ([]device.Device, error) {
	return c.targets(ctx, sel, true)
}

// LocalTargets reads only the controllers declared in settings.
func (c *Config) LocalTargets(ctx context.Context, sel device.Selector) ([]device.Device, error) {
	return c.targets(ctx, sel, false)
}

func (c *Config) targets(ctx context.Context, sel device.Selector, discover bool) ([]device.Device, error) {
	if c.members != nil {
		out := c.members.Select(sel)
		if len(out) == 0 {
			return nil, ErrNoTargets
		}
		return out, nil
	}
	static := make([]device.Device, 0, len(c.Controllers))
	for _, e := range c.Controllers {
		addr, err := netip.ParseAddr(e.Host)
		if err != nil {
			return nil, fmt.Errorf("%w: controller %q", ErrConfig, e.Host)
		}
		static = append(static, device.Device{ID: e.ID, Name: e.Name, Mgmt: addr, Platform: h3c.Platform, Vendor: "H3C", Site: e.Site, Role: e.Role, Model: e.Model, Labels: e.Labels})
	}
	sources := []inventory.Source{inventory.Static{Label: "controllers", Records: static}}
	if c.netdisco != nil && discover {
		nd := *c.netdisco
		nd.URL = firstNonEmpty(nd.URL, c.env["ND_URL"])
		if len(nd.Platforms) == 0 {
			nd.Platforms = []string{h3c.Platform}
		}
		sources = append(sources, inventory.Netdisco{Config: nd, Classifier: vendors.Builtin(), Credentials: inventory.NetdiscoCredentials{
			Username: c.env["ND_USERNAME"], Password: secret.New(c.env["ND_PASSWORD"]), APIKey: secret.New(c.env["ND_API_KEY"]),
			DBHost: c.env["ND_DB_HOST"], DBName: c.env["ND_DB_NAME"], DBUser: c.env["ND_DB_USER"], DBPassword: secret.New(c.env["ND_DB_PASS"]),
		}})
	}
	// Netdisco first, so that the operator's controller list wins.
	if len(sources) == 2 {
		sources[0], sources[1] = sources[1], sources[0]
	}
	inv, _, _, err := inventory.Load(ctx, sources...)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: inventory: %w", err)
	}
	out := inv.Select(sel)
	if len(out) == 0 {
		return nil, ErrNoTargets
	}
	return out, nil
}

func durationOr(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}
