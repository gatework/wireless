package bootstrap

import (
	"fmt"

	ncbootstrap "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/terminal"
	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/recording"
)

type sessionRecorder = terminal.Recorder

func (c *Config) sessionRecorder() (sessionRecorder, error) {
	if c.recorder != nil {
		return c.recorder, nil
	}
	root := (nbootstrap.Env{Home: c.home, Environ: c.env}).DataRoot()
	open, err := (recording.Target{Root: root, Home: c.home}).Recorder(c.env)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return terminal.RecordWith(open), nil
}

func environmentPort(env nbootstrap.Env, profile nbootstrap.Environment, path string, noSettings bool) ops.Dialer {
	target := recording.Target{Root: env.DataRoot(), Home: env.Home, Module: "wireless", Environment: profile.Name}
	return ncbootstrap.EnvironmentPort(env, profile, ncbootstrap.WithCredentialSettings(path, noSettings), ncbootstrap.WithRecorderProvider(target.Recorder))
}

// DataPath isolates explicit private directories from earlier layouts.
func DataPath(root string) string { return nbootstrap.VersionedDir(root) }
