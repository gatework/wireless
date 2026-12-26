//go:build !netops_next

package bootstrap

import (
	"github.com/gatework/expect/record"
	ncbootstrap "github.com/gatework/net-connector/bootstrap"
	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/ops"
)

// The netops_next implementation lives in development/netops-next.json.
// Its SDK adds store/recording, which cannot be imported in this module
// even behind a build tag: go mod tidy resolves all tagged imports.
type sessionRecorder = *record.Recorder

func (c *Config) sessionRecorder() (sessionRecorder, error) {
	if c.disableRecording {
		return record.Disabled(), nil
	}
	return c.recorder, nil
}

func environmentPort(env nbootstrap.Env, profile nbootstrap.Environment, _ string) ops.Dialer {
	return ncbootstrap.EnvironmentPort(env, profile)
}

// DataPath keeps explicit directories unchanged with the published SDK.
func DataPath(root string) string { return root }
