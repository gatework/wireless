package cli

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

// defaultSince is how far back roaming history is read by default.
const defaultSince = 24 * time.Hour

// tracks replays only the identities selected by the current query.
// A complete empty or failed table takes precedence over positive sightings.
func (a *app) tracks(ctx context.Context, d time.Duration, keep func(wireless.MAC) bool) ([]roam.Track, error) {
	cfg, err := a.config(ctx)
	if err != nil || cfg.Snapshot != "" || a.fresh == nil || len(a.fresh.Controllers) == 0 {
		return nil, err
	}
	path, err := a.historyPath(cfg)
	if err != nil {
		return nil, err
	}
	targets, keys := a.trackScope()
	if len(targets) == 0 {
		return nil, nil
	}
	now := a.env.Now()
	history := observations.History{Path: path, Targets: targets}
	expected := make([]string, 0, len(keys))
	for _, key := range keys {
		expected = append(expected, key)
	}
	tracks, found, err := workflow.MobilityInScope(ctx, history, cfg.Vendor(), now.Add(-d), now.Add(time.Nanosecond), cfg.Models.Roaming, keep, expected)
	if found || err != nil {
		return tracks, err
	}
	return journalTracks(ctx, cfg, now.Add(-d), now, keys, keep)
}

// Never widen the scope if a host has two identities or a receipt no longer
// matches the selected device. A nil History.Targets would select every AC.
func (a *app) trackScope() ([]device.Device, map[string]string) {
	targets := make([]device.Device, 0, len(a.fresh.Controllers))
	keys := make(map[string]string, len(a.fresh.Controllers))
	for _, row := range a.fresh.Controllers {
		d := row.Device
		key := cache.DeviceKey(d, d.Labels["view"])
		if !d.Mgmt.IsValid() || d.Mgmt.String() != row.Host || keys[row.Host] != "" || row.Receipt != nil && row.Receipt.DeviceKey() != key {
			return nil, nil
		}
		keys[row.Host] = key
		targets = append(targets, d)
	}
	return targets, keys
}

func journalTracks(ctx context.Context, cfg *bootstrap.Config, start, end time.Time, keys map[string]string, keep func(wireless.MAC) bool) ([]roam.Track, error) {
	gaps := map[wireless.MAC]bool{}
	journal := cfg.Sightings()
	tracks, err := journal.Tracks(ctx, start, cfg.Models.Roaming, func(o roam.Observation) bool {
		if o.At.After(end) || keep != nil && !keep(o.MAC) {
			return false
		}
		if o.DeviceKey == "" || keys[o.Host] != o.DeviceKey {
			gaps[o.MAC] = true
			return false
		}
		return true
	})
	if err != nil || len(tracks) == 0 {
		return nil, err
	}
	for i := range tracks {
		if gaps[tracks[i].MAC] {
			// Never infer an adjacent transition through a hidden controller.
			tracks[i].Insufficient = true
			tracks[i].Events = nil
			tracks[i].PingPong = nil
		}
	}
	return tracks, nil
}

func (a *app) historyHosts() map[string]bool {
	if a.fresh == nil {
		return nil
	}
	hosts := make(map[string]bool, len(a.fresh.Controllers))
	for _, c := range a.fresh.Controllers {
		hosts[c.Host] = true
	}
	return hosts
}

// prepareTracks reads the history once even if an account matches many stations.
func (a *app) prepareTracks(ctx context.Context, d time.Duration, views []wireless.ClientView) error {
	if a.station != nil && a.station.history {
		return nil
	}
	keep := map[wireless.MAC]bool{}
	for _, v := range views {
		keep[v.Client.MAC] = true
	}
	tracks, err := a.tracks(ctx, d, func(m wireless.MAC) bool { return keep[m] })
	if err != nil {
		return err
	}
	a.journalTracks = make(map[wireless.MAC]roam.Track, len(tracks))
	for i := range tracks {
		a.journalTracks[tracks[i].MAC] = tracks[i]
	}
	return nil
}

// trackOf returns one station's track: the controller's own roam history
// when live and available, otherwise the sighting journal.
func (a *app) trackOf(ctx context.Context, v *wireless.ClientView, d time.Duration) *roam.Track {
	cfg, err := a.config(ctx)
	if err != nil {
		return nil
	}
	if a.station != nil && a.station.history && v.Controller.Host != "" {
		host, _ := netip.ParseAddr(v.Controller.Host)
		saved, ok := a.station.device(host).tracks[v.Client.MAC]
		proof := workflow.RoamEvidence{Controller: v.Controller.Host, MAC: v.Client.MAC, Status: "missing"}
		var observations []roam.Observation
		if ok {
			proof, observations = saved.window(proof, a.trackWindow, d)
			allowed := a.historyHosts()
			if allowed != nil && slices.ContainsFunc(observations, func(o roam.Observation) bool { return !allowed[o.Host] }) {
				proof.Status, proof.Records, observations = "out_of_scope", 0, nil
			}
		}
		if a.fresh != nil {
			a.fresh.Roaming = append(a.fresh.Roaming, proof)
		}
		if len(observations) > 0 {
			t := cfg.Models.Roaming.Analyze(observations)
			t.ReportedBy = v.Controller.Host
			return &t
		}
		if ok || cfg.Snapshot != "" {
			return nil
		}
	}
	if a.journalTracks != nil {
		t, found := a.journalTracks[v.Client.MAC]
		if !found {
			return nil
		}
		return &t
	}
	tracks, err := a.tracks(ctx, d, func(m wireless.MAC) bool { return m == v.Client.MAC })
	if err != nil {
		a.partialRead = err
		return nil
	}
	if len(tracks) == 0 {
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
	vendor        *h3c.Vendor
	extra         []string
	liveKey       string
	trackCommands map[string]wireless.MAC
	tracks        map[wireless.MAC]savedTrack
}

type savedTrack struct {
	at      time.Time
	records []wireless.RoamRecord
	valid   bool
}

func (d *stationDevice) saveTrack(ctx context.Context, mac wireless.MAC, o capture.Output) {
	records, err := d.vendor.RoamTrack(ctx, o)
	d.tracks[mac] = savedTrack{at: o.RecordedAt, records: records, valid: err == nil}
}

func (s savedTrack) window(p workflow.RoamEvidence, limit bool, d time.Duration) (workflow.RoamEvidence, []roam.Observation) {
	p.ObservedAt = s.at
	if !s.valid {
		p.Status = "unavailable"
		return p, nil
	}
	if limit {
		if s.at.IsZero() {
			p.Status = "time_unknown"
			return p, nil
		}
		p.WindowStart = s.at.Add(-d)
	}
	p.Status = "complete"
	obs := roam.FromRoamTrack(p.Controller, p.MAC, s.records)
	obs = slices.DeleteFunc(obs, func(o roam.Observation) bool {
		if o.At.IsZero() {
			p.Status = "time_unknown"
			return true
		}
		return limit && (o.At.Before(p.WindowStart) || o.At.After(p.ObservedAt))
	})
	p.Records = len(obs)
	return p, obs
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
		if exact && !radioLoad {
			a.station.point = base.ForStationOnly(mac)
		} else if exact {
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

func (r *stationRead) DecodeContext(ctx context.Context, c capture.Capture) (*wireless.Snapshot, error) {
	d := r.device(c.Host)
	snap, err := d.vendor.DecodeContext(ctx, c)
	if err != nil || d.liveKey == "" || d.liveKey != c.DeviceKey || len(d.trackCommands) == 0 || d.tracks != nil {
		return snap, err
	}
	// Only read tracks from the capture returned by the checked probe stages.
	d.tracks = make(map[wireless.MAC]savedTrack)
	for cmd, mac := range d.trackCommands {
		if o, ok := c.Output(cmd); ok {
			d.saveTrack(ctx, mac, o)
		}
	}
	r.remember(c.Host, d)
	return snap, ctx.Err()
}

func (r *stationRead) ProbeCommands(dev device.Device, dims []evidence.Dimension) []string {
	d := r.device(dev.Mgmt)
	if d.liveKey != "" && d.liveKey != cache.DeviceKey(dev, dev.Labels["view"]) {
		return r.point.ProbeCommands(dev, dims)
	}
	cmds := d.vendor.ProbeCommands(dev, dims)
	if slices.Contains(dims, wireless.DimensionClients) {
		cmds = append(cmds, d.extra...)
	}
	return cmds
}

var _ ops.OptionalProbes = (*stationRead)(nil)

// OptionalCommands schedules a separate, identity-checked read on the same
// session. A cached radio listing must never initiate a live follow-up.
func (r *stationRead) OptionalCommands(dev device.Device) []string {
	d := r.device(dev.Mgmt)
	if d.liveKey == "" || d.liveKey != cache.DeviceKey(dev, dev.Labels["view"]) {
		return nil
	}
	return slices.Clone(d.extra)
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

// A rejected radio query must not invalidate the client's independent
// mobility query. Without a peer listing the decoder keeps the load unknown.
func (r *stationRead) radioProbe(v *h3c.Vendor, client wireless.Client) string {
	if r.radioLoad {
		if cmd := v.RadioClientsCommand(client); cmd != "" && bootstrap.AllowsProbe(h3c.Platform, cmd) {
			return cmd
		}
	}
	return ""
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
			if command := r.radioProbe(d.vendor, client); command != "" {
				d.extra = []string{command}
				break
			}
		}
	}
	r.remember(c.Host, d)
}

func (r *stationRead) matched(ctx context.Context, v *h3c.Vendor, c capture.Capture) []wireless.Client {
	s := v.Stations(ctx, c)
	macs := map[wireless.MAC]bool{}
	for _, auth := range s.Sessions() {
		if r.query.MatchSession(&auth) {
			macs[auth.MAC] = true
		}
	}
	var clients []wireless.Client
	for _, client := range s.Clients.Facts {
		if r.query.MatchClient(client) || macs[client.MAC] {
			clients = append(clients, client)
		}
	}
	return clients
}

// supplementSnapshot loads the serving radio and roam tracks identified by the
// selected station records. A missing track stays unknown on offline replay.
func (r *stationRead) supplementSnapshot(ctx context.Context, set *snapshot.Set, c capture.Capture) (capture.Capture, error) {
	r.inspect(ctx, c)
	d := r.device(c.Host)
	requested := slices.Clone(d.extra)
	tracks := map[string]wireless.MAC{}
	if r.history {
		d.vendor = d.vendor.WithCaptureLocation(ctx, c)
		for _, client := range r.matched(ctx, d.vendor, c) {
			command := h3c.RoamTrackCommand(client.MAC)
			requested = append(requested, command)
			tracks[command] = client.MAC
		}
	}
	if len(requested) == 0 {
		return c, nil
	}
	extra, err := set.ReadCommands(ctx, c.Host, func(cmd string) bool { return slices.Contains(requested, cmd) })
	if err != nil {
		return c, err
	}
	d.tracks = make(map[wireless.MAC]savedTrack)
	for _, o := range extra.Outputs {
		if mac, ok := tracks[o.Command]; ok {
			d.extra = append(d.extra, o.Command)
			d.saveTrack(ctx, mac, o)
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

var _ ops.IdentityReporter = stationSession{}

func (s stationSession) Identity() cache.IdentityStatus {
	if reporter, ok := s.Session.(ops.IdentityReporter); ok {
		return reporter.Identity()
	}
	return cache.IdentityUnavailable
}

func (s stationSession) Collect(ctx context.Context, commands []string, b *budget.Budget) (capture.Capture, error) {
	ctx = budget.WithContext(ctx, b)
	// Return exactly this stage's outputs. NetOps validates the first stage
	// before asking OptionalCommands for the controller-specific follow-up.
	c, err := ops.RunProbes(ctx, s.Session, s.dev, []ops.ProbeStage{{Dimension: wireless.DimensionClients, Commands: commands}})
	if err != nil {
		return c, err
	}
	d := s.read.device(s.dev.Mgmt)
	if _, ok := c.Answer(d.vendor.CollectCommands(wireless.DimensionClients)[0]); !ok {
		return c, nil
	}
	d = stationDevice{vendor: d.vendor.WithCaptureLocation(ctx, c), liveKey: c.DeviceKey, trackCommands: make(map[string]wireless.MAC)}
	for _, client := range s.read.matched(ctx, d.vendor, c) {
		if cmd := s.read.radioProbe(d.vendor, client); cmd != "" {
			d.extra = append(d.extra, cmd)
		}
		if s.read.history {
			cmd := h3c.RoamTrackCommand(client.MAC)
			d.extra = append(d.extra, cmd)
			d.trackCommands[cmd] = client.MAC
		}
	}
	s.read.remember(s.dev.Mgmt, d)
	return c, ctx.Err()
}
