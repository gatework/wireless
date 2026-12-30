package inspect

import (
	"context"

	"github.com/gatework/wireless"
)

const redundancySampleLimit = 3

type redundancySamples []apCandidate

func (g *redundancySamples) add(c apCandidate) {
	if len(*g) < redundancySampleLimit {
		*g = append(*g, c)
	}
}

// Keep the same inventory denominator as ap.list. ReconcileTunnels alone
// decides pairs, including the stricter tunnel clock and the prerequisite
// running pair for a shared idle registration.
func (row *Redundancy) summarize(ctx context.Context, list apList, view wireless.TunnelView) error {
	totals := view.Totals()
	row.Observations, row.Objects = totals.APRows, totals.APs
	row.Paired, row.SharedIdle = totals.BackupReplicas, totals.IdleReplicas
	if row.Objects == row.Paired+row.SharedIdle {
		return ctx.Err()
	}

	// An unmatched row is not necessarily one-sided. Competing claims,
	// missing hardware identity and incomparable samples stay unknown.
	serials := make(map[string]int)
	macs := make(map[wireless.MAC]int)
	conflicts := make(map[*wireless.AccessPoint]*sweep)
	for _, c := range list.rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		if other := view.RoleConflict(c.ap); other != nil {
			conflicts[c.ap] = c.s
		}
		serials[c.ap.HardwareSerial()]++
		macs[c.ap.MAC]++
	}
	row.RoleConflicts = len(conflicts) / 2

	// Bound memory independently of fleet size. Preserve member and AP
	// order within each priority, even when a conflict is discovered last.
	var backups, uncertain, masters redundancySamples
	for _, c := range list.rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		ap := c.ap
		if !ap.Running() || view.APMirrored(ap) {
			continue
		}
		if other := view.RoleConflict(ap); other != nil {
			peer := conflicts[other]
			if c.s.key < peer.key && len(row.Samples) < redundancySampleLimit {
				row.Samples = append(row.Samples, projectAPPeer(view, c.s, ap, peer, other))
			}
			continue
		}
		serial := ap.HardwareSerial()
		unique := serial != "" && serials[serial] == 1 && !ap.MAC.IsZero() && ap.MAC.Unicast() && macs[ap.MAC] == 1
		switch {
		case unique && ap.TunnelRole == wireless.TunnelBackup:
			row.BackupOnly++
			backups.add(c)
		case unique && ap.TunnelRole == wireless.TunnelMaster:
			row.MasterOnly++
			masters.add(c)
		default:
			uncertain.add(c)
		}
	}
	row.Unknown = row.Objects - row.Paired - row.SharedIdle - 2*row.RoleConflicts - row.BackupOnly - row.MasterOnly
	row.addSamples(view, backups, uncertain, masters)
	return ctx.Err()
}

func (row *Redundancy) addSamples(view wireless.TunnelView, groups ...redundancySamples) {
	for _, group := range groups {
		for _, c := range group {
			if len(row.Samples) == redundancySampleLimit {
				return
			}
			row.Samples = append(row.Samples, projectAPPeer(view, c.s, c.ap, nil, nil))
		}
	}
}
