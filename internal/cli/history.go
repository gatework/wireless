package cli

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

// defaultSince is how far back roaming history is read by default.
const defaultSince = 24 * time.Hour

// tracks reads the sighting journal since d ago and analyzes it per
// station. keep, when set, limits the stations. It returns nil when the
// journal holds nothing, so rules that need history are skipped rather
// than concluding "no roaming problems".
func (a *app) tracks(ctx context.Context, d time.Duration, keep func(wireless.MAC) bool) ([]roam.Track, error) {
	cfg, err := a.config(ctx)
	// Imported runtime snapshots contain controller responses. Wireless
	// accumulates its local sightings journal independently of those captures.
	if err != nil || cfg.Snapshot != "" {
		return nil, err
	}
	var filter func(roam.Observation) bool
	if keep != nil {
		filter = func(o roam.Observation) bool { return keep(o.MAC) }
	}
	obs, err := cfg.Sightings().Read(ctx, a.env.Now().Add(-d), filter)
	if err != nil || len(obs) == 0 {
		return nil, err
	}
	return cfg.Models.Roaming.Tracks(obs), nil
}

// trackOf returns one station's track: the controller's own roam history
// when live and available, otherwise the sighting journal.
func (a *app) trackOf(ctx context.Context, v *wireless.ClientView, d time.Duration) *roam.Track {
	cfg, err := a.config(ctx)
	if err != nil {
		return nil
	}
	if a.station != nil {
		host, _ := netip.ParseAddr(v.Controller.Host)
		if records := a.station.device(host).tracks[v.Client.MAC]; len(records) != 0 {
			t := cfg.Models.Roaming.Analyze(roam.FromRoamTrack(v.Controller.Host, v.Client.MAC, records))
			return &t
		}
	}
	tracks, err := a.tracks(ctx, d, func(m wireless.MAC) bool { return m == v.Client.MAC })
	if err != nil || len(tracks) == 0 {
		return nil
	}
	return &tracks[0]
}

// stationRead selects each controller's command scope and remembers the
// conditional reads made on its session. NetOps owns TTL and source selection.
type stationRead struct {
	base, point        *h3c.Vendor
	query              wireless.Query
	history, radioLoad bool
	mu                 sync.RWMutex
	devices            map[netip.Addr]stationDevice
}

type stationDevice struct {
	vendor *h3c.Vendor
	extra  []string
	tracks map[wireless.MAC][]wireless.RoamRecord
}

func (a *app) stationIndex(ctx context.Context, q wireless.Query, history, radioLoad bool, dims ...evidence.Dimension) (*wireless.Index, error) {
	cfg, err := a.loadConfig(ctx, bootstrap.Options{Query: true})
	if err != nil {
		return nil, err
	}
	mac, exact := q.MAC()
	readHistory := history && (cfg.Cache.Mode == workflow.ModeLive || cfg.Snapshot != "")
	if exact || readHistory || cfg.Cache.Mode == workflow.ModeLive {
		base := cfg.Vendor()
		a.station = &stationRead{base: base, point: base, query: q,
			history: readHistory, radioLoad: radioLoad,
			devices: make(map[netip.Addr]stationDevice)}
		if exact {
			a.station.point = base.ForStation(mac)
		}
	}
	return a.index(ctx, dims...)
}

func (a *app) readVendor(cfg *bootstrap.Config) workflow.Vendor {
	if a.station != nil {
		return a.station
	}
	return cfg.Vendor()
}

func (r *stationRead) Decode(c capture.Capture) *wireless.Snapshot {
	return r.device(c.Host).vendor.Decode(c)
}

func (r *stationRead) ProbeCommands(dev device.Device, dims []evidence.Dimension) []string {
	d := r.device(dev.Mgmt)
	cmds := d.vendor.ProbeCommands(dev, dims)
	if slices.Contains(dims, wireless.DimensionClients) {
		cmds = append(cmds, d.extra...)
	}
	return cmds
}

func (r *stationRead) device(host netip.Addr) stationDevice {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if d, ok := r.devices[host]; ok {
		return d
	}
	return stationDevice{vendor: r.point}
}

func (r *stationRead) remember(host netip.Addr, d stationDevice) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.devices[host] = d
}

// inspect recognizes historical controller-wide listings and newer point
// lookups by their original command names. Neither represents the other in storage.
func (r *stationRead) inspect(ctx context.Context, c capture.Capture) {
	if r.base == r.point {
		return
	}
	d := stationDevice{vendor: r.point.ForCapture(c)}
	cmd := d.vendor.CollectCommands(wireless.DimensionClients)[0]
	if point, ok := c.Answer(cmd); r.radioLoad && cmd != h3c.CommandClients && ok {
		for _, client := range r.point.Clients(ctx, capture.Capture{Outputs: []capture.Output{point}}).Facts {
			if command := r.point.RadioClientsCommand(client); command != "" {
				d.extra = []string{command}
				break
			}
		}
	}
	r.remember(c.Host, d)
}

// supplementSnapshot loads the serving radio and roam tracks identified by the
// selected station records. A missing track stays unknown on offline replay.
func (r *stationRead) supplementSnapshot(ctx context.Context, dir string, c capture.Capture) (capture.Capture, error) {
	r.inspect(ctx, c)
	d := r.device(c.Host)
	requested := slices.Clone(d.extra)
	tracks := map[string]wireless.MAC{}
	if r.history {
		for _, client := range d.vendor.Clients(ctx, c).Facts {
			if r.query.MatchClient(client) {
				command := h3c.RoamTrackCommand(client.MAC)
				requested = append(requested, command)
				tracks[command] = client.MAC
			}
		}
	}
	if len(requested) == 0 {
		return c, nil
	}
	extra, err := snapshot.ReadDirSome(ctx, dir, func(cmd string) bool { return slices.Contains(requested, cmd) })
	if err != nil {
		return c, err
	}
	if !extra.Empty() && extra.DeviceKey != c.DeviceKey {
		return c, snapshot.ErrCorrupt
	}
	d.tracks = make(map[wireless.MAC][]wireless.RoamRecord)
	for _, o := range extra.Outputs {
		if mac, ok := tracks[o.Command]; ok {
			d.extra = append(d.extra, o.Command)
			if o.OK() {
				d.tracks[mac], _ = d.vendor.RoamTrack(ctx, o)
			}
		}
	}
	r.remember(c.Host, d)
	c.Outputs = append(c.Outputs, extra.Outputs...)
	return c, nil
}

// stationStore establishes the query scope from the capture already loaded
// by NetOps, including its recheck under the device refresh lock.
type stationStore struct {
	workflow.Store
	read *stationRead
}

// LoadCommands includes covering listings for the requested dimensions and
// loads the serving radio only after the station record identifies it.
func (s stationStore) LoadCommands(ctx context.Context, host netip.Addr, commands []string) (capture.Capture, bool, error) {
	requested := s.read.point.CoveringCommands(commands)
	c, found, err := s.Store.LoadCommands(ctx, host, requested)
	if err != nil || !found {
		return c, found, err
	}
	s.read.inspect(ctx, c)
	extra := s.read.device(host).extra
	if len(extra) == 0 || slices.Contains(requested, extra[0]) {
		return c, found, nil
	}
	peers, _, err := s.Store.LoadCommands(ctx, host, extra)
	c.Outputs = append(c.Outputs, peers.Outputs...)
	return c, found, err
}

func (s stationStore) ValidateDevice(d device.Device) error {
	if st, ok := s.Store.(interface{ ValidateDevice(d device.Device) error }); ok {
		return st.ValidateDevice(d)
	}
	return nil
}

type stationDialer struct {
	ops.Dialer
	read *stationRead
}

func (d stationDialer) Open(ctx context.Context, dev device.Device, use func(context.Context, ops.Session) error) (error, error) {
	return d.Dialer.Open(ctx, dev, func(ctx context.Context, sess ops.Session) error {
		return use(ctx, stationSession{Session: sess, dev: dev, read: d.read})
	})
}

type stationSession struct {
	ops.Session
	dev  device.Device
	read *stationRead
}

func (s stationSession) Collect(ctx context.Context, commands []string) (capture.Capture, error) {
	c, err := s.Session.Collect(ctx, commands)
	if err != nil {
		return c, err
	}
	d := s.read.device(s.dev.Mgmt)
	if _, ok := c.Answer(d.vendor.CollectCommands(wireless.DimensionClients)[0]); !ok {
		return c, nil
	}
	d.extra, d.tracks = nil, make(map[wireless.MAC][]wireless.RoamRecord)
	var stations []wireless.MAC
	for _, client := range d.vendor.Clients(ctx, c).Facts {
		if !s.read.query.MatchClient(client) {
			continue
		}
		if cmd := d.vendor.RadioClientsCommand(client); s.read.radioLoad && cmd != "" {
			d.extra = append(d.extra, cmd)
		}
		if s.read.history {
			d.extra = append(d.extra, h3c.RoamTrackCommand(client.MAC))
			stations = append(stations, client.MAC)
		}
	}
	pending := slices.DeleteFunc(slices.Clone(d.extra), func(cmd string) bool {
		_, seen := c.Output(cmd)
		return seen
	})
	follow, err := ops.RunProbes(ctx, s.Session, s.dev, []ops.ProbeStage{{Dimension: wireless.DimensionClients, Commands: pending}})
	c.Outputs = append(c.Outputs, follow.Outputs...)
	for _, mac := range stations {
		if o, ok := follow.Answer(h3c.RoamTrackCommand(mac)); ok {
			d.tracks[mac], _ = d.vendor.RoamTrack(ctx, o)
		}
	}
	s.read.remember(s.dev.Mgmt, d)
	return c, err
}
