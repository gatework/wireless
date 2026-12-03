package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/wireless/vendors/h3c"
)

var errInventory = fmt.Errorf("%w: wireless controller inventory is required", ErrConfig)

// readSettings selects the service's environment before admitting settings
// scoped to a network. A foreign document can contain its own cache and journal.
func (o Options) readSettings(ctx context.Context, layout nboot.Env) (file, string, *nboot.Environment, error) {
	doc, err := layout.ReadSettings(ctx, o.ConfigPath, o.NoSettings)
	if err != nil {
		return file{}, "", nil, err
	}
	var f file
	if doc.Path != "" {
		if err := nboot.DecodeYAML(doc.Body, &f); err != nil {
			return file{}, "", nil, fmt.Errorf("bootstrap: %s: %w", doc.Path, err)
		}
	}
	if bound := o.OperatorEnvironment; bound != "" && f.Environment != "" && f.Environment != bound {
		f = file{}
		doc.Path = ""
	}
	name := cmp.Or(o.OperatorEnvironment, o.Environment)
	profile, err := layout.ReadEnvironment(ctx, name, f.Environment)
	if o.OperatorEnvironment == "default" && errors.Is(err, fs.ErrNotExist) {
		err = nil // A fresh service can describe settings before an inventory is configured.
	}
	return f, doc.Path, profile, err
}

// AcceptsSnapshot reports whether every manifest member belongs to the
// currently configured wireless inventory, including members with missing data.
func (c *Config) AcceptsSnapshot(set *snapshot.Set) bool {
	if set == nil || c.Environment == nil || set.Manifest.Environment != c.Environment.Name ||
		set.Manifest.Kind != "runtime" || len(set.Manifest.Members) == 0 {
		return false
	}
	for _, m := range set.Manifest.Members {
		if !c.hasController(m.Device) {
			return false
		}
	}
	return true
}

func (c *Config) hasController(d device.Device) bool {
	if c.members == nil || d.Platform != h3c.Platform {
		return false
	}
	current, ok := c.members.ByAddr(d.Mgmt)
	return ok && current.Platform == d.Platform && current.ID == d.ID && current.Labels["view"] == d.Labels["view"]
}
