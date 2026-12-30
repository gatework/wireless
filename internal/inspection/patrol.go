package inspection

import (
	"context"
	"errors"
	"io/fs"

	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless/internal/bootstrap"
)

// Patrol uses the same static inventory, current policy and historical grants as inspect.
func Patrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	rt := Runtime{Environment: q.Environment, Home: q.Layout.Home, Environ: make([]string, 0, len(q.Layout.Environ))}
	for k, v := range q.Layout.Environ {
		rt.Environ = append(rt.Environ, k+"="+v)
	}
	r, err := rt.reader(ctx, "", true)
	if errors.Is(err, bootstrap.ErrNoTargets) {
		return patrol.Report{Gaps: []string{"inventory_unavailable"}}, nil
	}
	if err != nil {
		return patrol.Report{}, err
	}
	if q.Environment != "" && r.Environment != q.Environment {
		return patrol.Report{}, environment.ErrReplayUnavailable
	}
	p, err := r.Patrol(ctx, q)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, environment.ErrReplayUnavailable) {
		return patrol.Report{Gaps: []string{"observation_unavailable"}}, nil
	}
	return p, err
}
