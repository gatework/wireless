package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/event"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/job"

	"github.com/gatework/wireless/internal/bootstrap"
)

type watchSink struct {
	job.History
	recordErr, publishErr error
	runs, events          atomic.Int64
}

func (s *watchSink) Record(_ context.Context, _ job.Run) error {
	s.runs.Add(1)
	return s.recordErr
}

func (s *watchSink) Publish(_ context.Context, events ...event.Event) error {
	s.events.Add(int64(len(events)))
	return s.publishErr
}

func TestWatchPartialFleet(t *testing.T) {
	t.Parallel()
	s := batch.Summary{Requested: 2, Counts: map[batch.State]int{batch.StateSucceeded: 1}, Devices: []batch.DeviceSummary{
		{State: batch.StateSucceeded}, {State: batch.StateFailed, Codes: []failure.Code{failure.CodeTimeout}},
	}}
	summary, err := watchOutcome(s, nil)
	if summary != "1/2 controllers complete" || failure.Primary(err) != failure.CodeTimeout {
		t.Fatal(summary, err)
	}
	s.Devices = s.Devices[:1]
	summary, err = watchOutcome(s, failure.New(failure.CodeStorage, "publication"))
	if summary != "1/2 controllers complete" || !slices.Equal(failure.Classify(err), []failure.Code{failure.CodeStorage, failure.CodeIncomplete}) {
		t.Fatal(summary, err)
	}
	s.Requested = 1
	s.Interrupted = true
	if _, err := watchOutcome(s, nil); err == nil {
		t.Fatal("interrupted round succeeded")
	}
}

func TestWatchRetainsDeliveryFailures(t *testing.T) {
	t.Parallel()
	for _, badRun := range []bool{false, true} {
		detail := errors.New("private storage detail")
		sink := &watchSink{recordErr: detail, publishErr: detail}
		var stderr bytes.Buffer
		log := &watchLog{History: sink, events: sink, stderr: &stderr}
		got, err := runWatch(t.Context(), bootstrap.Watch{Interval: time.Minute}, 1, log, time.Now, func(context.Context, string) (string, error) {
			if badRun {
				return "", detail
			}
			return "1/1 controllers complete", nil
		})
		want := 0
		if badRun {
			want = 1
		}
		if !errors.Is(err, errIncomplete) || got.Status != job.StatusFailed || got.Rounds != 1 || got.Failed != want || got.HistoryErrors != 1 || got.EventErrors != want || sink.events.Load() != int64(want) {
			t.Fatalf("round=%+v error=%v", got, err)
		}
		if stderr.Len() == 0 || strings.Contains(stderr.String(), detail.Error()) {
			t.Fatalf("unexpected diagnostic: %q", stderr.String())
		}
	}
}

func TestWatchRecoversAfterSweepTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		sweep, err := job.Every(time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		sink := new(watchSink)
		log := &watchLog{History: sink, events: sink, stderr: io.Discard}
		cfg := bootstrap.Watch{Interval: 40 * time.Second, Sweep: &sweep, SweepTimeout: 5 * time.Second}
		got, err := runWatch(t.Context(), cfg, 3, log, time.Now, func(ctx context.Context, name string) (string, error) {
			if name == jobSweep {
				<-ctx.Done()
				return "", ctx.Err()
			}
			return "1/1 controllers complete", nil
		})
		if !errors.Is(err, errIncomplete) || got.Rounds != 3 || got.Failed != 0 || got.Sweeps != 1 || got.FailedSweeps != 1 || sink.events.Load() != 1 {
			t.Fatalf("rounds=%+v err=%v", got, err)
		}
	})
}

func TestWatchTwoDays(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		sink := new(watchSink)
		log := &watchLog{History: sink, events: sink, stderr: io.Discard}
		sweep, err := job.Every(6*time.Hour + time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		cfg := bootstrap.Watch{Interval: 2 * time.Minute, Sweep: &sweep, SweepTimeout: 30 * time.Minute}
		var observed atomic.Int64
		ctx := job.Observe(t.Context(), func(job.Run) { observed.Add(1) })
		start := time.Now()
		got, err := runWatch(ctx, cfg, 1441, log, time.Now, func(context.Context, string) (string, error) { return "4/4 controllers complete", nil })
		if err != nil || got.Status != job.StatusSucceeded || got.Rounds != 1441 || got.Sweeps != 7 || time.Since(start) != 48*time.Hour || observed.Load() != 1448 || sink.runs.Load() != 1448 {
			t.Fatalf("rounds=%+v observed=%d duration=%s err=%v", got, observed.Load(), time.Since(start), err)
		}
	})
}

func TestWatchShutdown(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		sink := new(watchSink)
		log := &watchLog{History: sink, events: sink, stderr: io.Discard}
		start := time.Now()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(time.Second, cancel)
		got, err := runWatch(ctx, bootstrap.Watch{Interval: time.Minute}, 0, log, time.Now, func(ctx context.Context, _ string) (string, error) { <-ctx.Done(); return "", ctx.Err() })
		if !errors.Is(err, context.Canceled) || got.Status != job.StatusCancelled || got.Failed != 0 || sink.events.Load() != 0 || sink.runs.Load() != 1 || time.Since(start) != time.Second {
			t.Fatal(got, err)
		}
	})
}
