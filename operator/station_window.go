package operator

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

const (
	// StationWindowRunLimit is the maximum number of pinned batches.
	StationWindowRunLimit = 100
	// StationWindowMemberLimit bounds controller receipts across all batches.
	StationWindowMemberLimit = 2048
	stationEventLimit        = 12
)

// ErrStationWindowLimit means replay would exceed the run or member budget.
// No partial counts are returned.
var ErrStationWindowLimit = errors.New("wireless: station window exceeds replay limit")

// StationWindowRequest restricts private replay to current Targets and the
// historical Selector. Both clocks are command times, inclusive then exclusive.
type StationWindowRequest struct {
	DBPath     string
	Targets    []device.Device
	Selector   device.Selector
	MAC        wireless.MAC
	Start, End time.Time
	// Runs pins batches in caller order. Nil selects by observation time.
	// An explicitly empty slice never falls back to a broader search.
	Runs []string
}

// StationWindow summarizes verified client tables. Samples counts physical
// polls. Associations includes moves but excludes proven standby replicas.
// Absences is per controller and cannot establish a disconnection.
// Incomplete refers to the client timeline. A separate table failure
// prevents negative conclusions on that dimension, not on client coverage.
type StationWindow struct {
	Samples            int                  `json:"samples"`
	Associations       int                  `json:"associations"`
	Absences           int                  `json:"absences"`
	Replicas           int                  `json:"replicas"`
	Roams              int                  `json:"roams"`
	Reassociations     int                  `json:"reassociations"`
	Conflicts          int                  `json:"conflicts"`
	MissingControllers int                  `json:"missing_controllers"`
	SupplementalGaps   []string             `json:"supplemental_gaps,omitempty"`
	Incomplete         bool                 `json:"incomplete"`
	First              time.Time            `json:"first,omitzero"`
	Last               time.Time            `json:"last,omitzero"`
	APEcho             *StationEchoChange   `json:"ap_echo,omitempty"`
	Presence           *StationPresence     `json:"presence,omitempty"`
	Events             []StationWindowEvent `json:"events"`
}

// StationWindowEvent is a receipt reference without station or network details.
// ObservedAt is the command clock, including for a controller's conflict log.
type StationWindowEvent struct {
	CollectionID string    `json:"collection_id"`
	DeviceKey    string    `json:"device_key"`
	Kind         string    `json:"kind"`
	ObservedAt   time.Time `json:"observed_at"`
}

// ReadStationWindow replays local receipts only. A caller supplying Runs should
// keep selection and replay inside the same environment.Read generation guard.
func ReadStationWindow(ctx context.Context, q StationWindowRequest) (StationWindow, error) {
	if err := ctx.Err(); err != nil {
		return StationWindow{}, err
	}
	if q.DBPath == "" || q.MAC.IsZero() || !q.MAC.Unicast() || q.Start.IsZero() || q.End.IsZero() || !q.Start.Before(q.End) {
		return StationWindow{}, environment.ErrReplayUnavailable
	}
	if len(q.Runs) > StationWindowRunLimit || len(q.Targets) > StationWindowMemberLimit {
		return StationWindow{}, ErrStationWindowLimit
	}
	targets := make([]device.Device, 0, len(q.Targets))
	keys := make(map[string]bool, len(q.Targets))
	for _, d := range q.Targets {
		if !q.Selector.Match(d) {
			continue
		}
		if d.Platform != h3c.Platform || d.Validate() != nil {
			return StationWindow{}, environment.ErrReplayUnavailable
		}
		key := cache.DeviceKey(d, d.Labels["view"])
		if !keys[key] {
			keys[key] = true
			targets = append(targets, d)
		}
	}
	if len(targets) == 0 {
		return StationWindow{}, environment.ErrReplayUnavailable
	}
	q.Targets = targets
	out, err := q.replay(ctx)
	switch {
	case ctx.Err() != nil:
		return StationWindow{}, ctx.Err()
	case errors.Is(err, ErrStationWindowLimit), errors.Is(err, observations.ErrHistoryLimit):
		return StationWindow{}, ErrStationWindowLimit
	case err != nil:
		return StationWindow{}, environment.ErrReplayUnavailable
	}
	return out, nil
}

func (q StationWindowRequest) replay(ctx context.Context) (StationWindow, error) {
	if q.Runs != nil {
		return q.replayRuns(ctx)
	}
	var out StationWindow
	err := environment.Read(ctx, q.DBPath, func(db *sql.DB) error {
		runs, more, err := environment.SelectRuns(ctx, db, "wireless", q.Selector, q.Start, q.End, StationWindowRunLimit)
		if err != nil {
			return err
		}
		if more {
			return ErrStationWindowLimit
		}
		q.Runs = make([]string, len(runs))
		for i := range runs {
			q.Runs[len(runs)-1-i] = runs[i].ID
		}
		out, err = q.replayRuns(ctx)
		return err
	})
	return out, err
}

func (q StationWindowRequest) replayRuns(ctx context.Context) (StationWindow, error) {
	h := observations.History{
		Path: q.DBPath, Targets: q.Targets, Runs: q.Runs, MaxMembers: StationWindowMemberLimit,
		Accept: func(d device.Device, _ string) bool { return q.Selector.Match(d) },
	}
	opts := workflow.TimelineOptions{IncludeAbsent: true, RequireExactAbsence: true}
	timeline, err := opts.Replay(ctx, h, h3c.New(h3c.Options{}), q.MAC, q.Start, q.End, roam.DefaultParams(), nil)
	if err != nil {
		return StationWindow{}, err
	}
	return stationSummary(timeline, len(q.Targets), len(q.Runs)), nil
}

// Replay sorts by observation clock. A controller seen elsewhere in the
// window cannot fill a missing table in this round. Overlapping rounds do
// not establish a before/after relationship either.
func stationSummary(t workflow.StationTimeline, controllers, runs int) StationWindow {
	out := StationWindow{Samples: t.ClientSamples, Incomplete: t.ClientSamples == 0 || len(t.MissingControllers) > 0}
	seen := make(map[string]bool, controllers)
	for i := range t.Events {
		e := &t.Events[i]
		if supplementalStationGap(e) {
			if dim := string(e.Dimension); !slices.Contains(out.SupplementalGaps, dim) {
				out.SupplementalGaps = append(out.SupplementalGaps, dim)
			}
		}
		if e.Kind != "association" && e.Kind != "absent" {
			continue
		}
		if out.First.IsZero() {
			out.First = e.ObservedAt
		}
		out.Last = e.ObservedAt
		seen[e.DeviceKey] = true
	}
	out.MissingControllers = max(0, controllers-len(seen))
	out.Incomplete = out.Incomplete || len(seen) != controllers || t.Incomplete && len(out.SupplementalGaps) == 0
	if !out.Incomplete {
		out.Presence = stationPresence(t.Events, controllers, runs)
		out.Incomplete = out.Presence == nil
		out.APEcho = stationEcho(t.Events, out.Presence)
	}
	out.project(t.Events)
	return out
}

// Count every fact, retaining the latest evidence in each priority band.
// Movement and conflict evidence take precedence over routine table polls.
func (w *StationWindow) project(events []workflow.StationEvent) {
	const (
		movement = iota
		conflict
		association
		absence
	)
	var bands [4][]StationWindowEvent
	for i := len(events) - 1; i >= 0; i-- {
		e := &events[i]
		kind, priority := e.Kind, association
		switch e.Kind {
		case "association":
			if e.Replica {
				w.Replicas++
				continue
			}
			w.Associations++
			if !w.Incomplete && e.Transition != "" {
				priority, kind = movement, string(e.Transition)
				if e.Transition == roam.EventReassoc {
					w.Reassociations++
				} else {
					w.Roams++
				}
			}
		case "absent":
			w.Absences++
			priority = absence
		case "ip_conflict":
			w.Conflicts++
			priority = conflict
		default:
			continue
		}
		if len(bands[priority]) < stationEventLimit {
			bands[priority] = append(bands[priority], StationWindowEvent{
				CollectionID: e.Collection, DeviceKey: e.DeviceKey, Kind: kind, ObservedAt: e.ObservedAt,
			})
		}
	}
	w.Events = make([]StationWindowEvent, 0, stationEventLimit)
	for _, band := range bands {
		w.Events = append(w.Events, band[:min(len(band), stationEventLimit-len(w.Events))]...)
	}
	slices.Reverse(w.Events)
	slices.SortStableFunc(w.Events, func(a, b StationWindowEvent) int { return a.ObservedAt.Compare(b.ObservedAt) })
}
