package bootstrap

import (
	"cmp"
	"fmt"
	"strings"
	"unicode"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

// Sources names the origin of effective settings. It never contains file
// paths, credentials or values supplied by a device or discovery service.
type Sources struct {
	Settings       string `json:"settings"`
	Environment    string `json:"environment"`
	Inventory      string `json:"inventory"`
	CacheDirectory string `json:"cache_dir"`
	Refresh        string `json:"refresh"`
	Snapshot       string `json:"snapshot"`
}

func validPath(p string) bool {
	return strings.TrimSpace(p) != "" && strings.IndexFunc(p, unicode.IsControl) < 0
}

// SetCacheDirectory applies an explicit CLI root relative to the caller.
func (c *Config) SetCacheDirectory(root string) error {
	if c.paths != nil {
		return fmt.Errorf("%w: --cache-dir is retired, use netops settings paths --module wireless", ErrConfig)
	}
	path := nboot.ResolvePath(root, ".", c.home)
	if !validPath(root) || path == "" {
		return fmt.Errorf("%w: invalid --cache-dir", ErrConfig)
	}
	c.CacheDir = DataPath(path)
	c.Sources.CacheDirectory = "flag"
	return nil
}

func (c *Config) resolveSources(doc nboot.SettingsFile, process map[string]string, f file) {
	o := c.source
	s := Sources{Settings: cmp.Or(doc.Source, "default"), Environment: "none", Inventory: "none", CacheDirectory: "default", Refresh: "default", Snapshot: "none"}
	if o.NoSettings {
		s.Settings = "disabled"
	}
	switch {
	case c.Environment != nil:
		s.Environment, s.Inventory = c.Environment.NameSource, "environment"
	case len(c.Controllers) != 0 && c.netdisco != nil:
		s.Inventory = "static_and_netdisco"
	case c.netdisco != nil:
		s.Inventory = "netdisco"
	case len(c.Controllers) != 0:
		s.Inventory = "static"
	}
	if o.OperatorEnvironment != "" {
		s.Environment = "operator"
	}
	switch {
	case c.paths != nil:
		s.CacheDirectory = "layout"
	case process["WIRELESS_CACHE"] != "":
		s.CacheDirectory = "WIRELESS_CACHE"
	case f.Cache.Dir != "":
		s.CacheDirectory = "settings"
	}
	switch {
	case c.Snapshot != "":
		s.Refresh = "snapshot"
		s.Snapshot = "settings"
		if o.Snapshot != "" {
			s.Snapshot = "flag"
		} else if process["WIRELESS_SNAPSHOT"] != "" {
			s.Snapshot = "WIRELESS_SNAPSHOT"
		}
	case o.Offline:
		c.Cache.Mode, s.Refresh = workflow.ModeOffline, "offline"
	case o.Live:
		c.Cache.Mode, s.Refresh = workflow.ModeLive, "live"
	case f.Cache.Refresh != "":
		s.Refresh = "settings"
	}
	c.Sources = s
}
