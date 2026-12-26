package workflow

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

// StationTimeline uses the command observation time for ordering. A timestamp
// reported by a controller is separate and can have a different UTC offset.
type StationTimeline struct {
	MAC        wireless.MAC   `json:"mac"`
	Start      time.Time      `json:"start"`
	End        time.Time      `json:"end"`
	Events     []StationEvent `json:"events"`
	Incomplete bool           `json:"incomplete"`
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
	AP             string             `json:"ap,omitempty"`
	SSID           string             `json:"ssid,omitempty"`
	Address        netip.Addr         `json:"address,omitzero"`
	IPv6           netip.Addr         `json:"ipv6,omitzero"`
	VLAN           int                `json:"vlan,omitempty"`
	AuthorizedVLAN int                `json:"authorized_vlan,omitempty"`
	Ambiguous      bool               `json:"ambiguous,omitempty"`
	Transition     roam.EventKind     `json:"transition,omitempty"`
	Gap            string             `json:"gap,omitempty"`
}

// Timeline never refreshes the cache. Only complete receipts for this exact
// MAC in [start,end) can supply a fact. Missing samples break movement inference.
func Timeline(ctx context.Context, h History, v Vendor, mac wireless.MAC, start, end time.Time, p roam.Params) (StationTimeline, error) {
	if err := ctx.Err(); err != nil {
		return StationTimeline{}, err
	}
	if mac.IsZero() || !mac.Unicast() || !start.Before(end) || p.Validate() != nil {
		return StationTimeline{}, errors.New("timeline: invalid station or window")
	}
	out := StationTimeline{MAC: mac, Start: start, End: end, Events: []StationEvent{}}
	seen := map[observationKey]bool{}
	err := h.Walk(ctx, start, end, func(id string, at time.Time, d device.Device, c capture.Capture, r cache.Receipt) error {
		key := cache.DeviceKey(d, d.Labels["view"])
		if r.DeviceKey() != key || c.DeviceKey != "" && c.DeviceKey != key || c.Host.IsValid() && c.Host.Unmap() != d.Mgmt.Unmap() {
			return errors.New("timeline: inconsistent member identity")
		}
		base := StationEvent{Collection: id, DeviceKey: key, Controller: d.ID, ObservedAt: at, Kind: "gap"}
		selected := capture.Capture{Host: d.Mgmt, DeviceKey: key}
		if r.Failure != "" && len(r.Dimensions) == 0 {
			base.Dimension, base.Gap = wireless.DimensionClients, "collection_failed"
			out.append(base)
		}
		for _, dim := range r.Dimensions {
			switch dim.Dimension {
			case wireless.DimensionClients, wireless.DimensionDot1X, wireless.DimensionMAC, wireless.DimensionConflicts, wireless.DimensionConfiguration:
			default:
				continue
			}
			if reason := selectObservation(key, &selected, c, dim, seen); reason != "" {
				gap := base
				gap.Dimension, gap.Gap = dim.Dimension, reason
				out.append(gap)
			}
		}
		if len(selected.Outputs) == 0 {
			return ctx.Err()
		}
		s, err := v.DecodeContext(ctx, selected)
		if err != nil {
			return err
		}
		out.addSnapshot(s, base)
		return ctx.Err()
	})
	if err != nil {
		return StationTimeline{}, err
	}
	if ctx.Err() != nil {
		return StationTimeline{}, ctx.Err()
	}
	out.movements(p)
	return out, nil
}

func (t *StationTimeline) append(e StationEvent) {
	if e.ObservedAt.Before(t.Start) || !e.ObservedAt.Before(t.End) {
		return
	}
	t.Incomplete = t.Incomplete || e.Gap != ""
	t.Events = append(t.Events, e)
}

func (t *StationTimeline) addSnapshot(s *wireless.Snapshot, base StationEvent) {
	if e, ok := t.tableEvent(base, wireless.DimensionClients, s.Clients.ObservedAt, s.Clients.Status, "association"); ok {
		e.SourceDigest = tableDigest(s.Clients)
		start := len(t.Events)
		for _, c := range s.Clients.Facts {
			if c.MAC == t.MAC {
				e.AP, e.SSID, e.Address, e.IPv6, e.VLAN = c.APName, c.SSID, c.IPv4, c.IPv6, c.VLAN
				t.append(e)
			}
		}
		if len(t.Events) == start {
			e.Kind = "absent"
			t.append(e)
		}
	}
	for _, sessions := range []evidence.Observation[wireless.AuthSession]{s.Dot1X, s.MAC} {
		if e, ok := t.tableEvent(base, sessions.Dimension, sessions.ObservedAt, sessions.Status, "authentication"); ok {
			e.SourceDigest = tableDigest(sessions)
			for _, a := range sessions.Facts {
				if a.MAC == t.MAC {
					e.AP, e.SSID, e.Address, e.IPv6 = a.APName, a.SSID, a.IPv4, a.IPv6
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

func (t *StationTimeline) movements(p roam.Params) {
	slices.SortStableFunc(t.Events, func(a, b StationEvent) int {
		return cmp.Or(a.ObservedAt.Compare(b.ObservedAt), cmp.Compare(a.Collection, b.Collection), cmp.Compare(a.DeviceKey, b.DeviceKey))
	})
	claims := map[string]int{}
	instants := map[time.Time]int{}
	gaps := map[string]bool{}
	for _, e := range t.Events {
		if e.Kind == "gap" && e.Dimension == wireless.DimensionClients {
			gaps[e.Collection] = true
		}
		if e.Kind == "association" {
			claims[e.Collection]++
			instants[e.ObservedAt.UTC()]++
		}
	}
	var last *StationEvent
	for i := range t.Events {
		e := &t.Events[i]
		// A complete table can disprove continuity on the previous AC.
		// Other ACs reporting no match do not imply a disconnection.
		if e.Kind == "absent" && claims[e.Collection] == 0 && last != nil && last.DeviceKey == e.DeviceKey {
			last = nil
		}
		if gaps[e.Collection] {
			last = nil
		}
		if e.Kind != "association" || gaps[e.Collection] {
			continue
		}
		if claims[e.Collection] > 1 || instants[e.ObservedAt.UTC()] > 1 {
			e.Ambiguous = true
			t.Incomplete = true
			last = nil
			continue
		}
		if last != nil && e.SSID == last.SSID && e.SSID != "" && e.ObservedAt.Sub(last.ObservedAt) <= p.Window {
			track := p.Analyze([]roam.Observation{
				{At: last.ObservedAt, Host: last.DeviceKey, AP: last.AP, MAC: t.MAC},
				{At: e.ObservedAt, Host: e.DeviceKey, AP: e.AP, MAC: t.MAC},
			})
			if len(track.Events) == 1 {
				e.Transition = track.Events[0].Kind
			}
		}
		last = e
	}
	t.Events = slices.DeleteFunc(t.Events, func(e StationEvent) bool { return e.Kind == "absent" })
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
