package inspect

import (
	"context"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

// Keep the verified identity and the fields exposed by ap.list. Radio
// ambiguity was checked against the complete table in sweep.check.
func (s *sweep) retainAPIdentity() {
	table := &s.snapshot.AccessPoints
	if !s.verified(aps) || s.refs[aps].Source != cache.SourceCollected ||
		slices.Contains(s.gaps, "decode_warning_"+string(aps)) {
		// A reused or partial claim can prevent pairing, never prove it.
		table.Status = evidence.StatusPartial
	}
	for i := range table.Facts {
		a := &table.Facts[i]
		*a = wireless.AccessPoint{
			Name: strings.Clone(a.Name), ID: a.ID, MAC: a.MAC, IP: a.IP,
			Serial: strings.Clone(a.Serial), Model: strings.Clone(a.Model),
			State: wireless.APState(strings.Clone(string(a.State))), TunnelRole: a.TunnelRole,
		}
	}
}

type apList struct {
	snapshots []*wireless.Snapshot
	rows      []apCandidate
}

type apCandidate struct {
	s      *sweep
	ap     *wireless.AccessPoint
	count  int
	radios int
	known  bool
}

// Local counts belong to the observed controller. Reduce the two full
// tables before loading the next member, preserving only AP row pointers.
func (l *apList) add(ctx context.Context, p *Page[AccessPoint], s *sweep) error {
	if s.verified(aps) {
		rows := s.snapshot.AccessPoints.Facts
		idx := wireless.NewServingRadios(rows)
		counts, aligned, err := s.apCounts(ctx, p, idx)
		if err != nil {
			return err
		}
		for i := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			ap := &rows[i]
			if p.Scope.APKey != "" && p.Scope.APKey != APKey(s.key, ap.Name) {
				continue
			}
			conflict := idx.Conflicting(ap.Name)
			if conflict {
				p.gap("ambiguous_ap")
			}
			l.rows = append(l.rows, apCandidate{s: s, ap: ap, count: counts[ap.Name],
				radios: len(ap.Radios), known: aligned && !conflict})
		}
	}
	s.snapshot.Clients.Facts = nil
	s.retainAPIdentity()
	l.snapshots = append(l.snapshots, s.snapshot)
	return ctx.Err()
}

func (l *apList) page(ctx context.Context, p *Page[AccessPoint], match func(AccessPoint) bool) error {
	var view wireless.TunnelView
	if p.Scope.DeviceKey == "" && p.Scope.APKey == "" && len(l.snapshots) > 1 {
		view = wireless.ReconcileTunnels(l.snapshots)
	}
	peer := make(map[*wireless.AccessPoint]string)
	for _, c := range l.rows {
		if primary := view.APPrimary(c.ap); primary != nil {
			peer[primary] = c.s.refs[aps].ID
		}
	}
	for _, c := range l.rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		ap, s := c.ap, c.s
		// Unfiltered lists can skip off-page keys. A targeted read must
		// count every matching AP before deciding whether the match is unique.
		if view.APReplica(ap) || match == nil && !p.take() {
			continue
		}
		key := APKey(s.key, ap.Name)
		row := AccessPoint{Object: ObjectRef{Kind: "ap", DeviceKey: s.key, APKey: key}, APID: ap.ID,
			Address: ap.IP.WithZone(""), State: "unknown", Radios: c.radios}
		if ap.State.Known() {
			row.State = string(ap.State)
		}
		if match != nil && (!match(row) || !p.take()) {
			continue
		}
		row.EvidenceRefs = s.ids(aps)
		if c.known {
			row.Clients = new(c.count)
			row.EvidenceRefs = append(row.EvidenceRefs, s.refs[clients].ID)
		}
		if id := peer[ap]; id != "" {
			row.EvidenceRefs = append(row.EvidenceRefs, id)
		}
		p.Rows = append(p.Rows, row)
	}
	return ctx.Err()
}
