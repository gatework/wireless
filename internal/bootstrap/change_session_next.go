//go:build netops_next

package bootstrap

import (
	"context"

	"github.com/gatework/netops/ops"
)

// The next SDK discovers each capability separately. In particular, a
// writable session without Saver must fail preflight before the first write.
func guardStation(s ops.Session, check func(context.Context) error) ops.Session {
	w, ok := s.(ops.Writer)
	if !ok {
		return s
	}
	guard := stationWriteSession{s, check, w.Write}
	saver, saves := s.(ops.Saver)
	cp, checkpoints := s.(ops.Checkpointer)
	cfg, captures := s.(ops.ConfigCapturer)
	if saves {
		return withStationSave(stationSaveSession{guard, saver.Save}, cp, cfg)
	}
	switch {
	case checkpoints && captures:
		return struct {
			stationWriteSession
			ops.Checkpointer
			ops.ConfigCapturer
		}{guard, cp, cfg}
	case checkpoints:
		return struct {
			stationWriteSession
			ops.Checkpointer
		}{guard, cp}
	case captures:
		return struct {
			stationWriteSession
			ops.ConfigCapturer
		}{guard, cfg}
	default:
		return guard
	}
}

func withStationSave(guard stationSaveSession, cp ops.Checkpointer, cfg ops.ConfigCapturer) ops.Session {
	switch {
	case cp != nil && cfg != nil:
		return struct {
			stationSaveSession
			ops.Checkpointer
			ops.ConfigCapturer
		}{guard, cp, cfg}
	case cp != nil:
		return struct {
			stationSaveSession
			ops.Checkpointer
		}{guard, cp}
	case cfg != nil:
		return struct {
			stationSaveSession
			ops.ConfigCapturer
		}{guard, cfg}
	default:
		return guard
	}
}
