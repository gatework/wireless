package workflow

import (
	"time"

	"github.com/gatework/wireless"
)

// Detach only the target's counters. A station history must not retain the
// inventory, radio tables, private labels or raw AP records across batches.
type stationEcho struct {
	at             time.Time
	uptime, online time.Duration
	role           wireless.TunnelRole
	requests, lost int
}

func (m *stationMember) echoFor(c *wireless.Client) *stationEcho {
	ap := m.aps[c.APName].row
	if ap == nil || ap.ID <= 0 || ap.ID != c.APID || ap.Name == "" || ap.Uptime <= 0 ||
		ap.MAC.IsZero() || !ap.MAC.Unicast() || ap.HardwareSerial() == "" ||
		ap.TunnelRole != wireless.TunnelMaster && ap.TunnelRole != wireless.TunnelUnknown ||
		m.tunnels.RoleConflict(ap) != nil || m.tunnels.APReplica(ap) || len(m.snapshot.AccessPoints.Issues) != 0 {
		return nil
	}
	if _, ok := ap.EchoSample(); !ok {
		return nil
	}
	return &stationEcho{at: m.snapshot.AccessPoints.ObservedAt, uptime: ap.Uptime, online: ap.Online,
		role: ap.TunnelRole, requests: ap.EchoRequests, lost: ap.LostEchoes}
}

// EchoChange reports the increase between two AP commands, never the
// controller's lifetime loss rate or the time a particular packet was lost.
type EchoChange struct {
	Start, End     time.Time
	Requests, Lost int
}

// EchoSince compares samples only across the same physical AP and tunnel.
// A takeover, counter reset or a discontinuous uptime invalidates the pair.
func (e *StationEvent) EchoSince(prev *StationEvent) (EchoChange, bool) {
	if prev == nil || prev.echo == nil || e.echo == nil || prev.Replica || e.Replica ||
		prev.DeviceKey != e.DeviceKey || prev.APID != e.APID || prev.AP != e.AP ||
		prev.tunnel != e.tunnel || prev.echo.role != e.echo.role {
		return EchoChange{}, false
	}
	a, b := prev.echo, e.echo
	elapsed := b.at.Sub(a.at)
	// The controller reports whole seconds. Require both clocks to
	// advance, allowing for truncation at each end of the interval.
	continuous := func(start, end time.Duration) bool {
		return end > start && (end-start-elapsed).Abs() <= 2*time.Second
	}
	if elapsed <= 0 || !continuous(a.uptime, b.uptime) ||
		(a.online > 0 || b.online > 0) && !continuous(a.online, b.online) {
		return EchoChange{}, false
	}
	diff := EchoChange{Start: a.at, End: b.at, Requests: b.requests - a.requests, Lost: b.lost - a.lost}
	if diff.Requests <= 0 || diff.Lost < 0 || diff.Lost > diff.Requests {
		return EchoChange{}, false
	}
	return diff, true
}
