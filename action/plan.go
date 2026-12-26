//go:build !netops_next

package action

import (
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
)

func planForDevice(meta change.Meta, target device.Device, assumed State, c Change) (*change.Plan[State], error) {
	return change.NewPlan(meta, target, assumed, change.Change[State](c), Fingerprint)
}
