package operator

import (
	"github.com/gatework/netops/v2/bootstrap"
	local "github.com/gatework/wireless/internal/bootstrap"
)

// LayoutSpec declares the module's storage and offline configuration check.
func LayoutSpec() bootstrap.ModuleSpec {
	return bootstrap.ModuleSpec{
		Name:     "wireless",
		Purposes: []bootstrap.Purpose{bootstrap.Cache, bootstrap.Changes, bootstrap.Observations, bootstrap.Jobs, bootstrap.Events, bootstrap.Recordings},
		Validate: func(env bootstrap.Env, doc bootstrap.SettingsFile) error {
			return local.ValidateLayoutSettings(env, doc.Body)
		},
	}
}
