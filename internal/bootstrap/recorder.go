package bootstrap

import (
	"fmt"

	ncbootstrap "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/terminal"
	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/recording"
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

func environmentPort(env nbootstrap.Env, profile nbootstrap.Environment, home string) ops.Dialer {
	layout := env
	layout.Home = home
	target := recording.Target{Root: layout.DataRoot(), Home: home, Module: "wireless", Environment: profile.Name}
	return ncbootstrap.EnvironmentPort(env, profile, ncbootstrap.WithRecorderProvider(target.Recorder))
}

// DataPath isolates explicit private directories from earlier layouts.
func DataPath(root string) string { return nbootstrap.VersionedDir(root) }
