package inspect

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/wireless"
)

// RedundancyGroup declares one logical management endpoint (single, stack)
// or two independent endpoints (dual). Order never assigns controller roles.
type RedundancyGroup struct {
	Mode    string   `yaml:"mode"`
	Devices []string `yaml:"devices"`
}

// RedundancyExpectations holds the current operator intent. It is never
// used to select devices, identify APs, or collapse physical observations.
type RedundancyExpectations struct {
	groups []RedundancyGroup
}

// NewRedundancyExpectations validates literal inventory IDs independently of
// the request's authorized inventory. The zero value disables comparison.
func NewRedundancyExpectations(groups []RedundancyGroup) (RedundancyExpectations, error) {
	var result RedundancyExpectations
	seen := make(map[string]bool)
	for i, g := range groups {
		want := 1
		switch g.Mode {
		case "single", "stack":
		case "dual":
			want = 2
		default:
			return RedundancyExpectations{}, fmt.Errorf("group %d: mode must be single, stack or dual", i)
		}
		if len(g.Devices) != want {
			return RedundancyExpectations{}, fmt.Errorf("group %d: %s requires %d device IDs", i, g.Mode, want)
		}
		for j, id := range g.Devices {
			// Device.Validate owns ID syntax, including the exception for
			// compressed IPv6 default IDs. No inventory lookup is needed.
			addr, err := netip.ParseAddr(id)
			if err != nil {
				addr = netip.IPv6Unspecified()
			}
			d := device.Device{ID: id, Mgmt: addr}
			if d.Validate() != nil || seen[id] {
				return RedundancyExpectations{}, fmt.Errorf("group %d: invalid or duplicate devices[%d]", i, j)
			}
			seen[id] = true
		}
		result.groups = append(result.groups, RedundancyGroup{Mode: g.Mode, Devices: slices.Clone(g.Devices)})
	}
	return result, nil
}

// RedundancyCheck compares the declared endpoints to running AP tunnels
// in this collection. Only jointly authorized keys and proof IDs may leave
// the reader. A mismatch describes observed registrations, never an outage.
type RedundancyCheck struct {
	Mode            string   `json:"mode"`
	DeviceKeys      []string `json:"device_keys"`
	Verdict         string   `json:"verdict"`
	Reason          string   `json:"reason"`
	Paired          int      `json:"paired"`
	RoleConflicts   int      `json:"role_conflicts"`
	UnexpectedPeers int      `json:"unexpected_peers"`
	Unverified      int      `json:"unverified"`
	EvidenceRefs    []string `json:"evidence_refs"`
}

func (r *Reader) compareExpectations(ctx context.Context, row *Redundancy, sample *apInventory, current map[string]device.Device, gaps []string) error {
	if len(r.RedundancyExpectations.groups) == 0 {
		return nil
	}
	// Observations are already restricted by both current and archived
	// identity. Never use a configured ID to discover another endpoint.
	visible := make(map[string]ObservationRef, row.Members)
	if sample != nil {
		for _, ref := range sample.observations {
			if d, ok := current[ref.DeviceKey]; ok {
				visible[d.ID] = ref
			}
		}
	} else {
		// A partial header was not replayed. Recheck its authorized keys
		// without loading any commands or fabricating evidence references.
		keys, err := r.members(ctx, row.Latest.ID, "")
		if err != nil {
			return err
		}
		for _, key := range keys {
			visible[current[key].ID] = ObservationRef{DeviceKey: key}
		}
	}
	for _, group := range r.RedundancyExpectations.groups {
		if err := ctx.Err(); err != nil {
			return err
		}
		check := group.check(visible, gaps)
		if len(check.DeviceKeys) != 0 {
			row.Expectations = append(row.Expectations, check)
		}
	}
	if sample == nil || len(row.Expectations) == 0 || len(gaps) != 0 {
		return ctx.Err()
	}
	return row.compareTunnels(ctx, sample)
}

func (g RedundancyGroup) check(visible map[string]ObservationRef, gaps []string) RedundancyCheck {
	c := RedundancyCheck{Mode: g.Mode, Verdict: "unknown", EvidenceRefs: []string{}}
	var first ObservationRef
	for _, id := range g.Devices {
		ref, ok := visible[id]
		if !ok {
			continue
		}
		c.DeviceKeys = append(c.DeviceKeys, ref.DeviceKey)
		if ref.ID != "" {
			c.EvidenceRefs = append(c.EvidenceRefs, ref.ID)
		}
		if first.DeviceKey == "" {
			first = ref
		} else if ref.ObservedAt.Sub(first.ObservedAt).Abs() > wireless.TunnelWindow {
			c.Reason = "observation_time_mismatch"
		}
	}
	switch {
	case len(c.DeviceKeys) != len(g.Devices):
		c.Reason = "scope_incomplete"
	case len(gaps) != 0:
		c.Reason = gaps[0]
	}
	return c
}

func (row *Redundancy) comparableGroups() map[string]*RedundancyCheck {
	byKey := make(map[string]*RedundancyCheck)
	for i := range row.Expectations {
		c := &row.Expectations[i]
		if c.Reason == "" {
			for _, key := range c.DeviceKeys {
				byKey[key] = c
			}
		}
	}
	return byKey
}

// Work only with relationships already proved by ReconcileTunnels across
// the entire authorized inventory. Pairing each configured group separately
// would hide competing observations on a third AC.
func (row *Redundancy) compareTunnels(ctx context.Context, sample *apInventory) error {
	byKey := row.comparableGroups()
	if len(byKey) == 0 {
		return ctx.Err()
	}
	hosts := make(map[string]*sweep)
	conflicts := make(map[*wireless.AccessPoint]*sweep)
	view := sample.view
	for _, c := range sample.list.rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		hosts[c.s.snapshot.Controller.Host] = c.s
		if view.RoleConflict(c.ap) != nil {
			conflicts[c.ap] = c.s
		}
	}
	var unexpected *APPeer
	for _, c := range sample.list.rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !c.ap.Running() {
			continue
		}
		check := byKey[c.s.key]
		switch {
		case view.APReplica(c.ap):
			peer := hosts[view.PeerHost(c.ap)]
			other := byKey[peer.key]
			if recordPair(check, other, c.s, peer) && unexpected == nil {
				unexpected = new(projectAPPeer(view, c.s, c.ap, peer, view.APPrimary(c.ap)))
			}
		case view.RoleConflict(c.ap) != nil:
			peer := conflicts[view.RoleConflict(c.ap)]
			if check != nil && (check != byKey[peer.key] || c.s.key < peer.key) {
				check.RoleConflicts++
				check.addPeerEvidence(peer)
			}
		case check != nil && !view.APMirrored(c.ap) && (check.Mode == "dual" || c.ap.TunnelRole == wireless.TunnelBackup):
			check.Unverified++
		}
	}
	for i := range row.Expectations {
		row.Expectations[i].conclude()
	}
	row.Samples = slices.DeleteFunc(row.Samples, func(ap APPeer) bool {
		check := byKey[ap.Object.DeviceKey]
		return check != nil && check.Verdict == "not_applicable"
	})
	if unexpected != nil {
		row.Samples = slices.Insert(row.Samples, 0, *unexpected)
		row.Samples = row.Samples[:min(len(row.Samples), redundancySampleLimit)]
	}
	return ctx.Err()
}

// Count an expected pair once, or an external pair once per affected group.
// Two undeclared endpoints remain outside this additional comparison.
func recordPair(left, right *RedundancyCheck, a, b *sweep) (unexpected bool) {
	if left == right {
		if left != nil {
			left.Paired++
		}
		return false
	}
	if left != nil {
		left.UnexpectedPeers++
		left.addPeerEvidence(b)
	}
	if right != nil {
		right.UnexpectedPeers++
		right.addPeerEvidence(a)
	}
	return true
}

func (c *RedundancyCheck) addPeerEvidence(peer *sweep) {
	if id := peer.refs[aps].ID; !slices.Contains(c.EvidenceRefs, id) {
		c.EvidenceRefs = append(c.EvidenceRefs, id)
	}
}

func (c *RedundancyCheck) conclude() {
	switch {
	case c.Reason != "":
		return
	case c.RoleConflicts > 0:
		c.Verdict, c.Reason = "mismatch", "role_conflict"
	case c.UnexpectedPeers > 0:
		c.Verdict, c.Reason = "mismatch", "unexpected_peer"
	case c.Unverified > 0:
		c.Reason = "peer_unverified"
	case c.Mode != "dual":
		c.Verdict, c.Reason = "not_applicable", "single_entry"
	case c.Paired > 0:
		c.Verdict, c.Reason = "match", "paired"
	default:
		c.Reason = "no_running_ap"
	}
}
