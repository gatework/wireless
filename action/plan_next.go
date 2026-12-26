//go:build netops_next

package action

import (
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
)

func planForDevice(meta change.Meta, target device.Device, assumed State, c Change) (*change.Plan[State], error) {
	codec, err := Codec()
	if err != nil {
		return nil, err
	}
	return codec.NewPlan(meta, target, assumed, c)
}
