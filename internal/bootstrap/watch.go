package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/event"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/notify"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/store/runs"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
)

// MinWatchInterval keeps watch from hammering controllers.
const MinWatchInterval = 30 * time.Second

// ValidWatchInterval ensures that the two-interval job deadline fits.
func ValidWatchInterval(interval time.Duration) bool {
	return interval >= MinWatchInterval && interval <= math.MaxInt64/2
}

// Watch is the configuration of wireless watch.
type Watch struct {
	// Interval overrides the sampling period of every selected dimension.
	Interval time.Duration
	// Sweep, when set, also collects every dimension on this schedule, so
	// that health and configuration evidence stay fresh.
	Sweep *job.Spec
	// SweepTimeout includes time spent waiting on a concurrent sampling job.
	SweepTimeout time.Duration
	// EventFile receives every event as JSON Lines; empty disables it.
	EventFile string
	// Webhook, when set, receives events at or above WebhookMinSeverity,
	// signed with $WIRELESS_WEBHOOK_SECRET.
	Webhook            string
	WebhookMinSeverity assess.Severity
}

// SamplingInterval keeps an explicit schedule independent from cache reuse.
// By default, sample the fastest requested class, or clients for plain watch.
func (w Watch) SamplingInterval(dims []evidence.Dimension) time.Duration {
	if w.Interval > 0 {
		return w.Interval
	}
	policy := workflow.DefaultPolicy()
	if len(dims) == 0 {
		return policy.TTL[wireless.DimensionClients]
	}
	interval := policy.TTL[dims[0]]
	for _, dim := range dims[1:] {
		interval = min(interval, policy.TTL[dim])
	}
	return interval
}

func watchConfig(f watchFile, loc *time.Location, data string, yamlPath func(string) string) (Watch, error) {
	w := Watch{Interval: f.Interval, Webhook: f.Events.Webhook, WebhookMinSeverity: assess.SeverityMedium}
	if w.Interval != 0 && !ValidWatchInterval(w.Interval) {
		return Watch{}, fmt.Errorf("%w: invalid watch.interval (minimum %s)", ErrConfig, MinWatchInterval)
	}
	w.SweepTimeout = f.SweepTimeout
	if w.SweepTimeout == 0 {
		w.SweepTimeout = 30 * time.Minute
	}
	if w.SweepTimeout < 0 {
		return Watch{}, fmt.Errorf("%w: negative watch.sweep_timeout", ErrConfig)
	}
	if f.Sweep != "" {
		s, err := job.ParseSpec(f.Sweep, loc)
		if err != nil {
			return Watch{}, fmt.Errorf("%w: watch.sweep: %w", ErrConfig, err)
		}
		w.Sweep = &s
	}
	switch f.Events.File {
	case "-":
	case "":
		w.EventFile = filepath.Join(data, "events.jsonl")
	default:
		w.EventFile = yamlPath(f.Events.File)
	}
	if f.Events.MinSeverity != "" {
		s, err := assess.ParseSeverity(f.Events.MinSeverity)
		if err != nil {
			return Watch{}, fmt.Errorf("%w: watch.events.min_severity: %w", ErrConfig, err)
		}
		w.WebhookMinSeverity = s
	}
	return w, nil
}

// Events builds the event bus of watch: the JSON Lines log and, when
// configured, the signed webhook.
func (c *Config) Events() (*event.Bus, error) {
	var routes []event.Route
	if c.Watch.EventFile != "" {
		f, err := notify.NewFile(c.Watch.EventFile)
		if err != nil {
			return nil, fmt.Errorf("bootstrap: events: %w", err)
		}
		routes = append(routes, event.Route{Name: "file", Sink: f})
	}
	if c.Watch.Webhook != "" {
		wh, err := notify.NewWebhook(notify.WebhookOptions{URL: c.Watch.Webhook, Secret: secret.New(c.env["WIRELESS_WEBHOOK_SECRET"])})
		if err != nil {
			return nil, fmt.Errorf("%w: watch.events.webhook: %w", ErrConfig, err)
		}
		routes = append(routes, event.Route{Name: "webhook", Sink: wh, Filter: event.Filter{MinSeverity: c.Watch.WebhookMinSeverity}})
	}
	bus, err := event.NewBus(routes...)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: events: %w", err)
	}
	return bus, nil
}

func (c *Config) jobsDir() string {
	if c.paths != nil {
		return c.paths.Jobs()
	}
	return filepath.Join(c.DataDir, "runs")
}

// Runs opens the run history of scheduled jobs.
func (c *Config) Runs() (*runs.History, error) {
	open := runs.Open
	if c.paths != nil {
		open = runs.OpenDir
	}
	h, err := open(c.jobsDir(), 0)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: runs: %w", err)
	}
	return h, nil
}

// RecentRuns reads existing job histories associated with the working collection.
func (c *Config) RecentRuns(ctx context.Context, names ...string) ([]job.Run, error) {
	if c.Snapshot != "" {
		return []job.Run{}, nil
	}
	if _, err := os.Stat(c.jobsDir()); errors.Is(err, os.ErrNotExist) {
		return []job.Run{}, nil
	} else if err != nil {
		return nil, err
	}
	h, err := c.Runs()
	if err != nil {
		return nil, err
	}
	out := make([]job.Run, 0, len(names))
	for _, name := range names {
		last, err := h.Last(ctx, name, 1)
		if err != nil {
			return nil, err
		}
		out = append(out, last...)
	}
	return out, nil
}
