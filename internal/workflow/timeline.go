package workflow

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/roam"
)

// StationTimeline uses the command observation time for ordering. A timestamp
// reported by a controller is separate and can have a different UTC offset.
type StationTimeline struct {
	MAC                wireless.MAC   `json:"mac"`
	Start              time.Time      `json:"start"`
	End                time.Time      `json:"end"`
	Events             []StationEvent `json:"events"`
	Incomplete         bool           `json:"incomplete"`
	ClientSamples      int            `json:"client_samples"`
	MissingControllers []string       `json:"missing_controllers"`
}

// StationEvent preserves the exact source of a fact without copying logins,
// raw command replies, vendor-specific extra attributes or authentication keys.
type StationEvent struct {
	Collection     string             `json:"collection_id"`
	DeviceKey      string             `json:"device_key"`
	Controller     string             `json:"controller"`
	Kind           string             `json:"kind"`
	Dimension      evidence.Dimension `json:"dimension"`
	ObservedAt     time.Time          `json:"observed_at"`
	SourceDigest   evidence.Digest    `json:"source_digest,omitempty"`
	DeviceTime     time.Time          `json:"device_time,omitzero"`
	host           string
	online         time.Duration
	onlineKnown    bool
	tunnel         roam.TunnelEvidence
	echo           *stationEcho
	APID           int            `json:"ap_id,omitempty"`
	AP             string         `json:"ap,omitempty"`
	SSID           string         `json:"ssid,omitempty"`
	Address        netip.Addr     `json:"address,omitzero"`
	IPv6           netip.Addr     `json:"ipv6,omitzero"`
	VLAN           int            `json:"vlan,omitempty"`
	AuthorizedVLAN int            `json:"authorized_vlan,omitempty"`
	Ambiguous      bool           `json:"ambiguous,omitempty"`
	Replica        bool           `json:"replica,omitempty"`
	Transition     roam.EventKind `json:"transition,omitempty"`
	Gap            string         `json:"gap,omitempty"`
}

// Timeline never refreshes the cache. Only complete receipts for this exact
// MAC in [start,end) can supply a fact. Missing samples break movement inference.
func Timeline(ctx context.Context, h History, v Vendor, mac wireless.MAC, start, end time.Time, p roam.Params, expected map[string]bool) (StationTimeline, error) {
	return TimelineOptions{RequireCompleteSweeps: true}.Replay(ctx, h, v, mac, start, end, p, expected)
}

// TimelineOptions controls local absence display and controller coverage.
type TimelineOptions struct {
	IncludeAbsent bool // expose complete, per-controller client tables without a match
	// RequireCompleteSweeps checks the authorized scope independently in
	// each sweep. A standby inventory alone cannot prove station absence.
	RequireCompleteSweeps bool
	// RequireExactAbsence prevents tolerated row-count drift from becoming
	// a negative sample when callers compare complete controller sweeps.
	RequireExactAbsence bool
}

// Replay reads verified history only. An absence on one controller says nothing
// about the station's association on another controller at the same instant.
func (o TimelineOptions) Replay(ctx context.Context, h History, v Vendor, mac wireless.MAC, start, end time.Time, p roam.Params, expected map[string]bool) (StationTimeline, error) {
	if err := ctx.Err(); err != nil {
		return StationTimeline{}, err
	}
	if mac.IsZero() || !mac.Unicast() || !start.Before(end) || p.Validate() != nil {
		return StationTimeline{}, errors.New("timeline: invalid station or window")
	}
	out := StationTimeline{MAC: mac, Start: start, End: end, Events: []StationEvent{}, MissingControllers: []string{}}
	observed := map[string]bool{}
	reader := newStationReader(v, false)
	err := reader.walk(ctx, h, start, end, func(batch []stationMember) error {
		for i := range batch {
			if err := ctx.Err(); err != nil {
				return err
			}
			m := &batch[i]
			for _, gap := range m.gaps {
				out.append(gap)
			}
			s := m.snapshot
			if s == nil {
				continue
			}
			if at := s.Clients.ObservedAt; s.Clients.Status.Complete() && !at.Before(start) && at.Before(end) {
				observed[m.base.Controller] = true
				out.ClientSamples++
			}
			out.addSnapshot(m, o.RequireExactAbsence)
		}
		return ctx.Err()
	})
	if err != nil {
		return StationTimeline{}, err
	}
	if ctx.Err() != nil {
		return StationTimeline{}, ctx.Err()
	}
	out.coverage(observed, expected)
	canInfer := len(out.MissingControllers) == 0
	if o.RequireCompleteSweeps && canInfer {
		out.sweepCoverage(expected)
	}
	out.movements(p, reader.polls, canInfer)
	if !o.IncludeAbsent {
		out.Events = slices.DeleteFunc(out.Events, func(e StationEvent) bool { return e.Kind == "absent" })
	}
	return out, nil
}

// A reader belongs to one replay. Movement inference and station timelines
// share device, receipt, command and deduplication checks.
type stationReader struct {
	observationReader
	clientsOnly bool
	polls       map[clientPoll]int
}

// Reused replies and exact repeats have already been discarded. Two distinct
// tables for one controller at one instant cannot establish an ordering.
type clientPoll struct {
	device string
	at     time.Time
}

type stationMember struct {
	base        StationEvent
	gaps        []StationEvent
	clientGapAt time.Time
	snapshot    *wireless.Snapshot
	tunnels     wireless.TunnelView
	aps         map[string]stationAP
}

func newStationReader(v Vendor, clientsOnly bool) stationReader {
	return stationReader{observationReader: newObservationReader(v), clientsOnly: clientsOnly, polls: map[clientPoll]int{}}
}

func (r stationReader) read(ctx context.Context, id string, at time.Time, d device.Device, c capture.Capture, receipt cache.Receipt) (stationMember, error) {
	if err := ctx.Err(); err != nil {
		return stationMember{}, err
	}
	key, err := historyKey(id, d, c, receipt)
	if err != nil {
		return stationMember{}, err
	}
	m := stationMember{base: StationEvent{host: d.Mgmt.String(), Collection: id, DeviceKey: key, Controller: d.ID, ObservedAt: at, Kind: "gap"}}
	if controller.ReceiptFailure(receipt) != "" {
		m.gap(wireless.DimensionClients, "collection_failed")
		return m, ctx.Err()
	}
	selected := r.selectTables(&m, d, c, receipt.Dimensions)
	if len(selected.Outputs) == 0 {
		return m, ctx.Err()
	}
	snap, err := r.vendor.DecodeContext(ctx, selected)
	if err != nil {
		return stationMember{}, err
	}
	// A station-scoped reply cannot describe the controller-wide listing.
	if snap.Station != nil && snap.Clients.Status.Complete() {
		snap.Clients.Status = evidence.StatusPartial
	}
	if snap.Clients.Status.Complete() {
		poll := clientPoll{key, snap.Clients.ObservedAt.UTC()}
		r.polls[poll]++
		if r.clientsOnly && r.polls[poll] > 1 {
			// The command can be in scope even when the sweep started
			// before the requested interval.
			m.gapAt(wireless.DimensionClients, "conflicting_observations", poll.at)
		}
	}
	m.snapshot = snap
	return m, ctx.Err()
}

func (r stationReader) selectTables(m *stationMember, d device.Device, c capture.Capture, dims []cache.DimensionReceipt) capture.Capture {
	selected := capture.Capture{Host: d.Mgmt, DeviceKey: m.base.DeviceKey}
	if clients, duplicate := historyDimension(dims, wireless.DimensionClients); duplicate {
		m.gap(wireless.DimensionClients, "incomplete_dimension")
	} else if clients != nil {
		if gap := r.selectObservation(d, &selected, c, *clients); gap.reason != "" {
			m.clientGapAt = gap.at
			m.gapAt(wireless.DimensionClients, gap.reason, cmp.Or(gap.at, m.base.ObservedAt))
		}
	}
	// A standby may have fresh AP inventory but no new client poll.
	r.includeAPs(d, &selected, c, dims)
	if r.clientsOnly {
		return selected
	}
	for _, dim := range dims {
		switch dim.Dimension {
		case wireless.DimensionDot1X, wireless.DimensionMAC, wireless.DimensionConflicts, wireless.DimensionConfiguration:
			if gap := r.selectObservation(d, &selected, c, dim); gap.reason != "" {
				m.gapAt(dim.Dimension, gap.reason, cmp.Or(gap.at, m.base.ObservedAt))
			}
		}
	}
	return selected
}

func (m *stationMember) gap(dim evidence.Dimension, reason string) {
	m.gapAt(dim, reason, m.base.ObservedAt)
}

func (m *stationMember) gapAt(dim evidence.Dimension, reason string, at time.Time) {
	e := m.base
	e.Dimension, e.Gap, e.ObservedAt = dim, reason, at
	m.gaps = append(m.gaps, e)
}

func (t *StationTimeline) append(e StationEvent) {
	if e.ObservedAt.Before(t.Start) || !e.ObservedAt.Before(t.End) {
		return
	}
	t.Incomplete = t.Incomplete || e.Gap != ""
	t.Events = append(t.Events, e)
}

func (t *StationTimeline) addSnapshot(m *stationMember, exactAbsence bool) {
	s, base := m.snapshot, m.base
	if e, ok := t.tableEvent(base, wireless.DimensionClients, s.Clients.ObservedAt, s.Clients.Status, "association"); ok {
		e.SourceDigest = tableDigest(s.Clients)
		start := len(t.Events)
		for i := range s.Clients.Facts {
			c := &s.Clients.Facts[i]
			if c.MAC == t.MAC {
				e.Replica = m.tunnels.ClientReplica(c)
				e.tunnel = m.tunnelFor(c)
				e.echo = m.echoFor(c)
				e.APID, e.online, e.onlineKnown = c.APID, c.Online, c.OnlineKnown
				e.AP, e.SSID, e.Address, e.IPv6, e.VLAN = strings.Clone(c.APName), strings.Clone(c.SSID), c.IPv4, c.IPv6, c.VLAN
				t.append(e)
			}
		}
		if len(t.Events) == start {
			e.Kind = "absent"
			// Count drift can be tolerable for positive observations, but
			// a missing row cannot disprove an association in this poll.
			if exactAbsence && slices.ContainsFunc(s.Clients.Issues, func(i evidence.Issue) bool { return i.Code == "count_drift" }) {
				e.Kind, e.Gap = "gap", "incomplete_decode"
			}
			t.append(e)
		}
	}
	for _, sessions := range []evidence.Observation[wireless.AuthSession]{s.Dot1X, s.MAC} {
		if e, ok := t.tableEvent(base, sessions.Dimension, sessions.ObservedAt, sessions.Status, "authentication"); ok {
			e.SourceDigest = tableDigest(sessions)
			for _, a := range sessions.Facts {
				if a.MAC == t.MAC {
					e.AP, e.SSID, e.Address, e.IPv6 = strings.Clone(a.APName), strings.Clone(a.SSID), a.IPv4, a.IPv6
					e.VLAN, e.AuthorizedVLAN, e.DeviceTime = a.InitialVLAN, a.AuthorizedVLAN, a.OnlineSince
					t.append(e)
				}
			}
		}
	}
	if e, ok := t.tableEvent(base, wireless.DimensionConflicts, s.Conflicts.ObservedAt, s.Conflicts.Status, "ip_conflict"); ok {
		e.SourceDigest = tableDigest(s.Conflicts)
		for _, conflict := range s.Conflicts.Facts {
			if conflict.NewMAC == t.MAC || conflict.OldMAC == t.MAC {
				e.Address, e.DeviceTime = conflict.IP, conflict.At
				t.append(e)
			}
		}
	}
}

func tableDigest[T any](table evidence.Observation[T]) evidence.Digest {
	if len(table.Sources) == 1 {
		return table.Sources[0].Digest
	}
	return ""
}

// Keep physical replicas on the timeline, but never let them compete for
// the station's position or become an endpoint of an inferred move.
func (e *StationEvent) claimsPosition() bool {
	return e.Kind == "association" && !e.Replica
}

func (t *StationTimeline) movements(p roam.Params, polls map[clientPoll]int, canInfer bool) {
	slices.SortStableFunc(t.Events, func(a, b StationEvent) int {
		return cmp.Or(a.ObservedAt.Compare(b.ObservedAt), cmp.Compare(a.Collection, b.Collection), cmp.Compare(a.DeviceKey, b.DeviceKey))
	})
	claims := map[string]int{}
	instants := map[time.Time]int{}
	gaps := map[string]bool{}
	for _, e := range t.Events {
		if e.Gap != "" && e.Dimension == wireless.DimensionClients {
			gaps[e.Collection] = true
		}
		if e.claimsPosition() {
			claims[e.Collection]++
			instants[e.ObservedAt.UTC()]++
		}
	}
	// An AC missing for the entire period may hide competing associations.
	// Otherwise only partial sweeps break the chain.
	var last *StationEvent
	for i := range t.Events {
		e := &t.Events[i]
		if (e.Kind == "association" || e.Kind == "absent") && polls[clientPoll{e.DeviceKey, e.ObservedAt.UTC()}] > 1 {
			e.Ambiguous = true
			t.Incomplete = true
			last = nil
			continue
		}
		// A complete table can disprove continuity on the previous AC.
		// Other ACs reporting no match do not imply a disconnection.
		if e.Kind == "absent" && claims[e.Collection] == 0 && last != nil && last.DeviceKey == e.DeviceKey {
			last = nil
		}
		if gaps[e.Collection] {
			last = nil
		}
		if !e.claimsPosition() {
			continue
		}
		if claims[e.Collection] > 1 || instants[e.ObservedAt.UTC()] > 1 {
			e.Ambiguous = true
			t.Incomplete = true
			last = nil
			continue
		}
		if !canInfer || gaps[e.Collection] {
			continue
		}
		if last != nil {
			t.markTransition(p, last, e)
		}
		last = e
	}
}

func (t *StationTimeline) markTransition(p roam.Params, last, e *StationEvent) {
	prev, next := last.observation(t.MAC), e.observation(t.MAC)
	if move, ok := p.Transition(prev, next); ok {
		e.Transition = move.Kind
	} else if reason := p.ContinuityGap(prev, next); reason != "" {
		e.Gap = reason
		if reason != "possible_controller_takeover" {
			t.Incomplete = true
		}
	}
}

func (e *StationEvent) observation(mac wireless.MAC) roam.Observation {
	return roam.Observation{At: e.ObservedAt, DeviceKey: e.DeviceKey, Host: e.host, SSID: e.SSID,
		APID: e.APID, AP: e.AP, MAC: mac, Online: e.online, OnlineKnown: e.onlineKnown, Tunnel: e.tunnel}
}

// tableEvent keeps data-quality gaps separate from positive station events.
func (t *StationTimeline) tableEvent(base StationEvent, dim evidence.Dimension, at time.Time, status evidence.Status, kind string) (StationEvent, bool) {
	e := base
	e.Dimension, e.ObservedAt, e.Kind = dim, at, kind
	if !status.Complete() && status != evidence.StatusNotRequested {
		e.Gap, e.Kind = "incomplete_decode", "gap"
		if at.IsZero() {
			e.ObservedAt = base.ObservedAt
		}
		t.append(e)
	}
	return e, status.Complete()
}

func (t *StationTimeline) coverage(observed, expected map[string]bool) {
	for id := range expected {
		if !observed[id] {
			t.MissingControllers = append(t.MissingControllers, id)
		}
	}
	slices.Sort(t.MissingControllers)
	t.Incomplete = t.Incomplete || t.ClientSamples == 0 || len(t.MissingControllers) != 0
}

// Evaluate coverage before projecting absent rows away. The authorized
// selection may be narrowed while replaying the history, so use its final
// value. Keep each proven association, but fence both sides of a partial poll.
func (t *StationTimeline) sweepCoverage(expected map[string]bool) {
	covered := make(map[string]map[string]bool)
	for _, e := range t.Events {
		if e.Dimension != wireless.DimensionClients {
			continue
		}
		if covered[e.Collection] == nil {
			covered[e.Collection] = map[string]bool{}
		}
		if e.Kind == "association" || e.Kind == "absent" {
			covered[e.Collection][e.Controller] = true
		}
	}
	good := make(map[string]bool, len(expected))
	for id := range expected {
		good[id] = len(covered) > 0
	}
	incomplete := make(map[string]bool)
	for batch, seen := range covered {
		for id := range expected {
			if !seen[id] {
				good[id] = false
				incomplete[batch] = true
			}
		}
	}
	for i := range t.Events {
		e := &t.Events[i]
		if incomplete[e.Collection] && e.Dimension == wireless.DimensionClients && e.Gap == "" {
			e.Gap = "incomplete_controller_sweep"
		}
	}
	t.coverage(good, expected)
}
