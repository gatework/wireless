//go:build !netops_next

package bootstrap

import (
	"context"

	"github.com/gatework/netops/ops"
)

func guardStation(s ops.Session, check func(context.Context) error) ops.Session {
	guard := stationSaveSession{stationWriteSession{s, check, s.Write}, s.Save}
	if reader, ok := s.(ops.ConfigReader); ok {
		return struct {
			stationSaveSession
			ops.ConfigReader
		}{guard, reader}
	}
	return guard
}
