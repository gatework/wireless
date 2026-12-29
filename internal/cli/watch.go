package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/admission"
	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

// Watch job names, shown in status.
const (
	jobClients = "clients"
	jobSweep   = "sweep"
)

func (a *app) watchCommand() *cobra.Command {
	var interval time.Duration
	var rounds int
	var flags collectionFlags
	cmd := &cobra.Command{
		Use: "watch", Short: shortWatch, Args: cobra.NoArgs,
		Example: "  wireless watch --all --interval 2m          # Ctrl-C 结束\n  wireless watch --select site=hq --interval 1m",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if a.json && rounds <= 0 {
				return fmt.Errorf("%w: --json requires positive --rounds", ncli.ErrUsage)
			}
			if interval != 0 && !bootstrap.ValidWatchInterval(interval) {
				return fmt.Errorf("%w: invalid --interval (minimum %s)", ncli.ErrUsage, bootstrap.MinWatchInterval)
			}
			dims, err := flags.resolve(a, cmd, false)
			if err != nil {
				return err
			}
			if len(flags.names) == 0 && !cmd.Flags().Changed("kind") {
				dims = nil
			}
			return a.watch(cmd.Context(), interval, rounds, dims, flags.parallel)
		},
	}
	flags.bind(cmd)
	cmd.Flags().DurationVar(&interval, "interval", 0, flagInterval)
	cmd.Flags().IntVar(&rounds, "rounds", 0, flagRounds)
	return cmd
}

// watch runs the client sampling job, and the configured full sweep, on
// their schedules until cancelled or rounds sampling runs are done. The
// first sampling runs at once. Runs never overlap, every run is recorded,
// and failures go to the event log and webhook.
func (a *app) watch(parent context.Context, interval time.Duration, rounds int, selected []evidence.Dimension, parallel int) error {
	cfg, err := a.config(parent)
	if err != nil {
		return err
	}
	if cfg.Cache.Mode == workflow.ModeOffline {
		return bootstrap.ErrOffline
	}
	if interval == 0 {
		interval = cfg.Watch.SamplingInterval(selected)
	}
	bus, err := cfg.Events()
	if err != nil {
		return err
	}
	history, err := cfg.Runs()
	if err != nil {
		return err
	}
	schedule := cfg.Watch
	if len(selected) > 0 {
		schedule.Sweep = nil
	}
	schedule.Interval = interval
	log := &watchLog{History: history, events: bus, stderr: a.env.Stderr}
	notify := ops.Notify{Publisher: log, Tool: "wireless"}
	result, err := runWatch(parent, schedule, rounds, log, a.env.Now, func(ctx context.Context, name string) (string, error) {
		dims := selected
		if len(dims) == 0 && name == jobClients {
			dims = []evidence.Dimension{wireless.DimensionClients}
		}
		ctx = admission.Scheduled(ctx)
		var refresh *cache.Policy
		if cfg.Environment != nil && cfg.Environment.Paths.Dir != "" && !a.live {
			p := cfg.Cache.Cache()
			p.Mode = cache.ModeAuto
			refresh = &p
		}
		res, err := a.collectWithPolicy(ctx, dims, parallel, true, 0, notify, "", refresh)
		if res.CollectionID != "" {
			log.mu.Lock()
			log.result.CollectionID = res.CollectionID
			log.mu.Unlock()
		}
		if ctx.Err() != nil {
			err = errors.Join(ctx.Err(), err)
		}
		return watchOutcome(res.Summary, err)
	})
	if a.json && result.Status != "" {
		if writeErr := a.emitJSON(result); writeErr != nil {
			return writeErr
		}
	}
	return err
}

// The scheduler serializes each job separately. Both jobs use the same
// selection, output and journal, so the entire round is the critical section.
type roundGate chan struct{}

func (g roundGate) run(ctx context.Context, collect func() (string, error)) (string, error) {
	select {
	case g <- struct{}{}:
		defer func() { <-g }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return collect()
}

// watchStatus prints the last run of each watch job.
func (a *app) watchStatus(recent []job.Run) {
	for _, r := range recent {
		state := statusWords[string(r.Status)]
		if len(r.Codes) > 0 {
			state += "（" + failureText(failure.New(r.Codes[0], "")) + "）"
		}
		a.printf(statusWatchLine, r.Job, a.age(r.Finished), state, r.Summary)
	}
}
