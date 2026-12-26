package bootstrap

import (
	"context"

	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
)

// A grant may change while the AC is answering a read or while the journal
// is being persisted. Keep the SDK's round-level check and check again at
// the write boundary, including the separate save operation.
type stationWriteDialer struct {
	ops.Dialer
	authorize func(device.Device) error
}

func (d stationWriteDialer) Open(ctx context.Context, target device.Device, run func(context.Context, ops.Session) error) (error, error) {
	return d.Dialer.Open(ctx, target, func(ctx context.Context, s ops.Session) error {
		guarded := guardStation(s, func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := d.authorize(target); err != nil {
				return failure.Wrap(failure.CodeRejected, "station authorization", err)
			}
			return nil
		})
		return run(ctx, guarded)
	})
}

type stationWriteSession struct {
	ops.Session
	check func(context.Context) error
	write func(context.Context, change.Command) error
}

var _ ops.Preflighter = stationWriteSession{}

// Preflight can reject a revoked grant before the SDK journals write intent.
// Always forward transport-specific checks, including save capability.
func (s stationWriteSession) Preflight(ctx context.Context, commands []change.Command, checkpoint string, save bool) error {
	if err := s.check(ctx); err != nil {
		return err
	}
	if pf, ok := s.Session.(ops.Preflighter); ok {
		return pf.Preflight(ctx, commands, checkpoint, save)
	}
	return nil
}

func (s stationWriteSession) Write(ctx context.Context, cmd change.Command) error {
	if err := s.check(ctx); err != nil {
		return err
	}
	return s.write(ctx, cmd)
}

type stationSaveSession struct {
	stationWriteSession
	save func(context.Context) error
}

func (s stationSaveSession) Save(ctx context.Context) error {
	if err := s.check(ctx); err != nil {
		return err
	}
	return s.save(ctx)
}
