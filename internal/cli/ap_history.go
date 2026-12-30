package cli

import (
	"context"
	"slices"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/workflow"
)

// History is optional context. It cannot change a finding, authorize a
// controller, trigger a refresh or widen the current device selection.
func (a *app) apHistoryFor(ctx context.Context, ix *wireless.Index, hosts map[string]bool) (map[*wireless.AccessPoint]health.APHistory, error) {
	if ctx.Err() != nil || a.snapshot != "" || a.cfg == nil || a.cfg.Snapshot != "" || a.fresh == nil {
		return nil, ctx.Err()
	}
	targets, keys := a.trackScope()
	sources := a.fresh.TunnelSources()
	for _, row := range a.fresh.Controllers {
		if hosts != nil && !hosts[row.Host] || row.Receipt == nil || controller.ReceiptFailure(*row.Receipt) != "" ||
			row.DeviceKey != keys[row.Host] || sources[row.Host].APs == "" {
			delete(keys, row.Host)
		}
	}
	targets = slices.DeleteFunc(targets, func(d device.Device) bool {
		_, ok := ix.Snapshot(d.Mgmt.String())
		return !ok || keys[d.Mgmt.String()] == ""
	})
	if len(targets) == 0 {
		return nil, ctx.Err()
	}
	path, err := a.historyPath(a.cfg)
	if err != nil || path == "" {
		return nil, ctx.Err()
	}
	h := observations.History{Path: path, Targets: targets, Accept: func(d device.Device, prompt string) bool {
		return !a.selector.Excludes(d, sysnameOf(prompt))
	}}
	result, err := workflow.APHistory(ctx, h, a.cfg.Vendor(), ix, keys, a.env.Now())
	if err != nil {
		// Never display a prefix from a failed replay as a complete history.
		return nil, ctx.Err()
	}
	return result, ctx.Err()
}

type apPeer struct {
	AP       *wireless.AccessPoint
	Host     string
	Conflict bool
}

// Index only the verified relationships. Conflicting role claims remain
// separate observations. Mirrored idle registrations have no elected master.
func apPeers(ix *wireless.Index) map[*wireless.AccessPoint]apPeer {
	if len(ix.Snapshots()) < 2 {
		return nil
	}
	tunnels := ix.Tunnels()
	hosts := make(map[*wireless.AccessPoint]string)
	for _, s := range ix.Snapshots() {
		for i := range s.AccessPoints.Facts {
			hosts[&s.AccessPoints.Facts[i]] = s.Controller.Host
		}
	}
	peers := make(map[*wireless.AccessPoint]apPeer)
	for ap, host := range hosts {
		if other := tunnels.RoleConflict(ap); other != nil {
			peers[ap] = apPeer{AP: other, Host: hosts[other], Conflict: true}
		} else if other := tunnels.APPrimary(ap); other != nil {
			peers[ap] = apPeer{AP: other, Host: hosts[other]}
			peers[other] = apPeer{AP: ap, Host: host}
		}
	}
	return peers
}

func apHistoryLabel(h health.APHistory) string {
	if label := apHistoryLabels[h.Class]; label != "" {
		return label
	}
	return apUnverified
}
