package workflow

import (
	"context"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
)

// CheckStationAccess checks cancellation on both sides of a potentially
// blocking inventory lookup. Local read-only callers may omit a grant.
// ApplyRequest.gate requires one for execution and dry-run rechecks.
func CheckStationAccess(ctx context.Context, target device.Device, authorize func(device.Device) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if authorize != nil {
		if err := authorize(target.Clone()); err != nil {
			return failure.Wrap(failure.CodeRejected, "workflow: station authorization", err)
		}
	}
	return ctx.Err()
}

// Deploy checks a whole wave before writing each planned journal record.
// A grant can expire while the record is being persisted. Check again at
// the transport boundary and leave the session's optional capabilities intact.
type stationDialer struct {
	ops.Dialer
	authorize func(device.Device) error
}

func (d stationDialer) Open(ctx context.Context, target device.Device, run func(context.Context, ops.Session) error) (error, error) {
	if err := CheckStationAccess(ctx, target, d.authorize); err != nil {
		return err, nil
	}
	return d.Dialer.Open(ctx, target, run)
}
