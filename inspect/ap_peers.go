package inspect

import (
	"context"
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
)

// APPeer explains one physical AP row's place in the authorized fleet list.
// Tunnel roles are per-AP observations. Included does not imply an active
// tunnel, especially for a shared idle registration or a role conflict.
type APPeer struct {
	Object         ObjectRef  `json:"object"`
	State          string     `json:"state"`
	TunnelRole     string     `json:"tunnel_role"`
	Included       bool       `json:"included"`
	Relation       string     `json:"relation"`
	Peer           *ObjectRef `json:"peer"`
	PeerState      string     `json:"peer_state,omitempty"`
	PeerTunnelRole string     `json:"peer_tunnel_role,omitempty"`
	EvidenceRefs   []string   `json:"evidence_refs"`
}

// APPeers anchors the request to one controller and AP. Only after verifying
// that row can other visible members of the same collection corroborate it.
func (r *Reader) APPeers(ctx context.Context, q Query) (Page[APPeer], error) {
	if err := ValidateQuery("ap.peers", q); err != nil {
		return Page[APPeer]{}, err
	}
	return guarded(ctx, r, func(ctx context.Context) (Page[APPeer], error) {
		p, err := newPage[APPeer](r, q)
		if err != nil {
			return p, err
		}
		keys, err := r.members(ctx, q.CollectionID, "")
		if err != nil {
			return p, err
		}
		if !slices.Contains(keys, q.DeviceKey) {
			return p, environment.ErrReplayUnavailable
		}
		p.Scope.Devices = len(keys)
		dims := []evidence.Dimension{aps}
		local, err := r.load(ctx, q.CollectionID, q.DeviceKey, dims, allowReuse)
		if err != nil {
			return p, err
		}
		p.record(local, dims)
		if !local.verified(aps) {
			return p, ctx.Err()
		}
		ap := local.selectedAP(q.APKey)
		if ap == nil {
			p.gap("ap_not_observed")
			return p, ctx.Err()
		}
		row, err := r.apPeer(ctx, &p, keys, local, ap)
		if err != nil {
			return p, err
		}
		if p.take() {
			p.Rows = append(p.Rows, row)
		}
		return p, ctx.Err()
	})
}

func (r *Reader) apPeer(ctx context.Context, p *Page[APPeer], keys []string, local *sweep, ap *wireless.AccessPoint) (APPeer, error) {
	local.retainAPIdentity()
	snapshots := []*wireless.Snapshot{local.snapshot}
	var candidates []*sweep
	dims := []evidence.Dimension{aps}
	for _, key := range keys {
		if key == local.key {
			continue
		}
		s, err := r.load(ctx, p.Scope.CollectionID, key, dims, allowReuse)
		if err != nil {
			return APPeer{}, err
		}
		// Keep competing claims, including reused rows, until the whole
		// visible batch is reconciled. Only a verified peer is projected.
		s.retainAPIdentity()
		snapshots = append(snapshots, s.snapshot)
		candidates = append(candidates, s)
	}
	view := wireless.ReconcileTunnels(snapshots)
	for _, s := range candidates {
		other, ok := s.snapshot.AccessPoint(ap.Name)
		if !ok || peerRelation(view, ap, other) == "" {
			continue
		}
		p.record(s, dims)
		return projectAPPeer(view, local, ap, s, other), ctx.Err()
	}
	p.gap("peer_unverified")
	return projectAPPeer(view, local, ap, nil, nil), ctx.Err()
}

// Reuse the exact same disclosure and proof rules for a drill-down and a
// sample from an already reconciled sweep. A name match is never sufficient.
func projectAPPeer(view wireless.TunnelView, local *sweep, ap *wireless.AccessPoint, peer *sweep, other *wireless.AccessPoint) APPeer {
	row := APPeer{
		Object: ObjectRef{Kind: "ap", DeviceKey: local.key, APKey: APKey(local.key, ap.Name)},
		State:  "unknown", TunnelRole: "unknown", Relation: "unverified",
		Included: !view.APReplica(ap), EvidenceRefs: local.ids(aps),
	}
	if ap.State.Known() {
		row.State = string(ap.State)
	}
	if ap.TunnelRole.Valid() {
		row.TunnelRole = ap.TunnelRole.String()
	}
	if other != nil {
		row.Relation = peerRelation(view, ap, other)
		row.Peer = &ObjectRef{Kind: "ap", DeviceKey: peer.key, APKey: APKey(peer.key, other.Name)}
		row.PeerState, row.PeerTunnelRole = string(other.State), other.TunnelRole.String()
		row.EvidenceRefs = append(row.EvidenceRefs, peer.refs[aps].ID)
	}
	return row
}

// A name match just locates candidate rows. Only the original row pointers
// recognized by the domain view can establish a relationship.
func peerRelation(view wireless.TunnelView, ap, other *wireless.AccessPoint) string {
	switch {
	case view.RoleConflict(ap) == other:
		return "role_conflict"
	case view.APPrimary(ap) == other || view.APPrimary(other) == ap:
		if ap.State == wireless.APIdle {
			return "shared_idle"
		}
		return "paired"
	default:
		return ""
	}
}
