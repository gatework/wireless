package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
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
	if err != nil {
		return nil, err
	}
	selected := map[string]bool{}
	if a.fresh != nil {
		for _, c := range a.fresh.Controllers {
			selected[c.Host] = true
		}
	}
	filter := func(o roam.Observation) bool {
		return (len(selected) == 0 || selected[o.Host]) && (keep == nil || keep(o.MAC))
	}
	journal := cfg.Sightings()
	if !a.collectFirst {
		journal = cfg.SavedSightings()
	}
	obs, err := journal.Read(ctx, a.env.Now().Add(-d), filter)
	if err != nil || len(obs) == 0 {
		return nil, err
	}
	return cfg.Models.Roaming.Tracks(obs), nil
}

// trackOf prefers the controller's own roaming history when available. A
// collection failure is reported as missing evidence, even if a journal exists.
func (a *app) trackOf(ctx context.Context, v *wireless.ClientView, d time.Duration) *roam.Track {
	cfg, err := a.config(ctx)
	if err != nil {
		return nil
	}
	params := cfg.Models.Roaming
	if v.Controller.Host != "" {
		records, known := a.roamTrack(ctx, cfg, v.Controller, v.Client.MAC)
		if known && len(records) > 0 {
			track := params.Analyze(roam.FromRoamTrack(v.Controller.Host, v.Client.MAC, records))
			return &track
		}
		if a.collectFirst || known {
			return nil
		}
	}
	tracks, err := a.tracks(ctx, d, func(m wireless.MAC) bool { return m == v.Client.MAC })
	if err != nil || len(tracks) == 0 {
		return nil
	}
	return &tracks[0]
}

// roamTrack records the station-specific read under its serving controller.
func (a *app) roamTrack(ctx context.Context, cfg *bootstrap.Config, ctrl wireless.Controller, mac wireless.MAC) ([]wireless.RoamRecord, bool) {
	d, ok := a.controllerDevice(ctrl)
	if !ok {
		return nil, false
	}
	cmd := h3c.RoamTrackCommand(mac)
	dim := evidence.Dimension("roam_track")
	v := cfg.Vendor()
	if !a.collectFirst {
		return a.savedRoamTrack(ctx, cfg, d, cmd)
	}
	store, err := cfg.RuntimeStore()
	if err != nil {
		a.incomplete = true
		return nil, false
	}
	var dialer ops.Dialer
	if cfg.HasCredentials(ctx) {
		dialer, err = cfg.Dialer(ctx)
		if err != nil {
			a.incomplete = true
			return nil, false
		}
	}
	policy := a.collectionPolicy(cfg)
	validate := func(ctx context.Context, c capture.Capture) error {
		o, ok := c.Answer(cmd)
		if !ok {
			return failure.New(failure.CodeIncomplete, "roam-track")
		}
		_, err := v.RoamTrack(ctx, o)
		return err
	}
	res, err := ops.Refresh(ctx, ops.RefreshRequest{
		Devices: []device.Device{d}, Dimensions: []evidence.Dimension{dim}, Probes: ops.ProbeTable{dim: cmd}, Snapshots: store, Dialer: dialer, Policy: policy.Policy, Timeout: policy.Timeout, Now: a.env.Now,
		Eligible: func(ctx context.Context, _ device.Device, c capture.Capture) (map[evidence.Dimension]bool, error) {
			return map[evidence.Dimension]bool{dim: validate(ctx, c) == nil}, ctx.Err()
		},
		OnCapture: func(ctx context.Context, _ device.Device, c capture.Capture) error { return validate(ctx, c) },
	})
	if err != nil {
		a.incomplete = true
		return nil, false
	}
	for _, r := range res.Receipts {
		a.fresh.Supplemental = append(a.fresh.Supplemental, r)
		if r.Failure != "" {
			a.incomplete = true
			if !a.json && !a.quiet {
				fmt.Fprintf(a.env.Stderr, "漫游记录采集失败  %s（%s）\n", d.Mgmt, r.Failure)
			}
			return nil, false
		}
	}
	if len(res.Captures) == 0 {
		a.incomplete = true
		return nil, false
	}
	o, ok := res.Captures[0].Answer(cmd)
	if !ok {
		a.incomplete = true
		return nil, false
	}
	records, err := v.RoamTrack(ctx, o)
	if err != nil {
		a.incomplete = true
	}
	return records, err == nil
}

func (a *app) savedRoamTrack(ctx context.Context, cfg *bootstrap.Config, d device.Device, cmd string) ([]wireless.RoamRecord, bool) {
	var c capture.Capture
	var err error
	if cfg.Environment != nil && cfg.Snapshot == "" {
		c, _, err = cfg.Fleet(device.Selector{}).Load(ctx, d.Mgmt)
	} else {
		root := firstNonEmpty(cfg.Snapshot, cfg.CacheDir)
		c, err = snapshot.ReadDirSome(ctx, filepath.Join(root, d.Mgmt.String()), func(s string) bool { return s == cmd })
	}
	if err != nil {
		a.incomplete = true
		return nil, false
	}
	o, ok := c.Output(cmd)
	if !ok {
		return nil, false
	}
	if !o.OK() {
		a.incomplete = true
		return nil, true
	}
	records, err := cfg.Vendor().RoamTrack(ctx, o)
	if err != nil {
		a.incomplete = true
	}
	return records, true
}
