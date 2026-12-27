package action

import (
	"fmt"
	"maps"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/wireless"
)

// Batch plans one action on one station across several controllers. A
// static blacklist lives on each controller separately, so blocking a
// station on one controller only lets it join through another; a block
// therefore normally targets every controller. For a block, online reports
// the controllers where the station is associated now; those plans also
// kick it, after listing it. Plan IDs are meta.ID suffixed with the
// controller's ID.
func Batch(meta change.Meta, kind Kind, mac wireless.MAC, controllers []device.Device, online func(device.Device) bool, r Renderer) ([]*change.Plan[State], error) {
	if len(controllers) == 0 {
		return nil, ErrInvalid
	}
	out := make([]*change.Plan[State], 0, len(controllers))
	for _, d := range controllers {
		m := meta
		m.ID = fmt.Sprintf("%s-%s", meta.ID, d.Mgmt)
		p, err := NewPlan(m, Request{Kind: kind, MAC: mac, Device: d}, r)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
		if kind == KindBlock && online != nil && online(d) {
			m.ID += "-kick"
			kick, err := newPlan(m, Request{Kind: KindKick, MAC: mac, Device: d}, r, p.Meta().ID)
			if err != nil {
				return nil, err
			}
			out = append(out, kick)
		}
	}
	return out, nil
}

// LinkedKick checks the entire pre-reviewed dependency. A matching step ID
// alone does not establish the station or the controller's inventory view.
func LinkedKick(block, kick *change.Plan[State]) bool {
	if block == nil || kick == nil {
		return false
	}
	parent, ok := Of(block)
	child, linked := Of(kick)
	if !ok || !linked || parent.Action != KindBlock || child.Action != KindKick ||
		child.Requires == "" || child.Requires != block.Meta().ID || child.MAC != parent.MAC {
		return false
	}
	a, b := block.Target(), kick.Target()
	return a.ID == b.ID && a.Mgmt == b.Mgmt && a.Platform == b.Platform && maps.Equal(a.Labels, b.Labels)
}
