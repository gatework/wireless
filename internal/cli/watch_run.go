package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/event"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/wireless/internal/bootstrap"
)

// Rounds and Failed retain their original meaning: terminal polling jobs.
// A scheduled full sweep and the recording of its result are separate work.
type watchResult struct {
	CollectionID  string     `json:"collection_id,omitempty"`
	Status        job.Status `json:"status"`
	Rounds        int        `json:"rounds"`
	Failed        int        `json:"failed"`
	Sweeps        int        `json:"sweeps,omitempty"`
	FailedSweeps  int        `json:"failed_sweeps,omitempty"`
	HistoryErrors int        `json:"history_errors,omitempty"`
	EventErrors   int        `json:"event_errors,omitempty"`
}

// watchLog observes the scheduler's actual outcomes without replacing any
// progress observer installed by a managed caller. The scheduler deliberately
// does not return persistence and notification errors to the job.
type watchLog struct {
	job.History
	events     event.Publisher
	stderr     io.Writer
	roundLimit int
	stop       context.CancelFunc
	mu         sync.Mutex
	result     watchResult
}

func (l *watchLog) Record(ctx context.Context, run job.Run) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	err := l.History.Record(ctx, run)
	l.mu.Lock()
	defer l.mu.Unlock()
	rounds, failed := &l.result.Rounds, &l.result.Failed
	if run.Job == jobSweep {
		rounds, failed = &l.result.Sweeps, &l.result.FailedSweeps
	}
	*rounds++
	// End a finite watch only after the scheduler has classified the final
	// result. Cancelling inside the job can hide a child cancellation as a
	// normal scheduler shutdown. Panics recovered by the scheduler also count.
	if run.Job == jobClients && l.roundLimit > 0 && *rounds >= l.roundLimit {
		l.stop()
	}
	if run.Status == job.StatusFailed {
		*failed++
	}
	status := statusWords[string(run.Status)]
	if len(run.Codes) > 0 {
		status += " (" + term.Chinese().Text(string(run.Codes[0])) + ")"
	}
	_ = term.Printf(l.stderr, msgWatchRun, run.Job, *rounds, status, run.Summary, durationCell(run.Duration()))
	if err != nil {
		l.result.HistoryErrors++
		_ = term.Printf(l.stderr, msgHistoryFailed, run.Job)
	}
	return err
}

func (l *watchLog) Publish(ctx context.Context, events ...event.Event) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	err := event.Emit(ctx, l.events, events...)
	if err != nil {
		l.mu.Lock()
		l.result.EventErrors++
		_ = term.Printf(l.stderr, msgEventUndelivered, failureText(err))
		l.mu.Unlock()
	}
	return err
}

func (l *watchLog) finish(ctx context.Context) (watchResult, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.result
	switch {
	case ctx.Err() != nil:
		r.Status = job.StatusCancelled
		return r, ctx.Err()
	case r.Failed+r.FailedSweeps+r.HistoryErrors+r.EventErrors > 0:
		r.Status = job.StatusFailed
		return r, errIncomplete
	default:
		r.Status = job.StatusSucceeded
		return r, nil
	}
}

// runWatch owns both schedule loops and joins them before taking the final
// snapshot. Only the client job counts towards --rounds.
func runWatch(parent context.Context, cfg bootstrap.Watch, rounds int, log *watchLog, now func() time.Time, collect func(context.Context, string) (string, error)) (watchResult, error) {
	every, err := job.Every(cfg.Interval)
	if err != nil {
		return watchResult{}, err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	log.roundLimit, log.stop = rounds, cancel
	gate := make(roundGate, 1)
	// Each scheduled job is a separate request. Local inherits any managed
	// caller's budget and cancellation without resetting either.
	var limits bootstrap.RequestLimits
	run := func(ctx context.Context, name string) (string, error) {
		return gate.run(ctx, func() (string, error) {
			request, err := limits.Local(ctx)
			if err != nil {
				return "", err
			}
			return collect(request, name)
		})
	}
	clients := job.Job{Name: jobClients, Spec: every, Timeout: 2 * cfg.Interval, Run: func(ctx context.Context) (string, error) {
		return run(ctx, jobClients)
	}}
	jobs := []job.Job{clients}
	if cfg.Sweep != nil {
		jobs = append(jobs, job.Job{Name: jobSweep, Spec: *cfg.Sweep, Timeout: cfg.SweepTimeout, Run: func(ctx context.Context) (string, error) {
			return run(ctx, jobSweep)
		}})
	}
	s, err := job.NewScheduler(jobs, job.Options{History: log, Events: log, Source: "wireless", Now: now})
	if err != nil {
		return watchResult{}, err
	}
	s.RunNow(ctx, clients)
	if ctx.Err() == nil {
		if err := s.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			return watchResult{}, err
		}
	}
	return log.finish(parent)
}

// A batch can return nil while carrying individual device failures. Preserve
// the requested denominator and the typed causes of partial results.
func watchOutcome(s batch.Summary, err error) (string, error) {
	ok := 0
	for _, d := range s.Devices {
		if d.State == batch.StateSucceeded {
			ok++
		}
	}
	summary := fmt.Sprintf("%d/%d controllers complete", ok, s.Requested)
	if s.Requested > 0 && s.Requested == len(s.Devices) && ok == s.Requested && s.Counts[batch.StateSucceeded] == ok && !s.Interrupted {
		return summary, err
	}
	if s.Requested == 0 && err != nil {
		return "", err
	}
	code := failure.CodeIncomplete
	for _, d := range s.Devices {
		if d.State != batch.StateSucceeded && len(d.Codes) > 0 {
			code = d.Codes[0]
			break
		}
	}
	return summary, errors.Join(err, failure.New(code, "watch: incomplete collection"))
}
