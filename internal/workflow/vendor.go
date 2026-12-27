package workflow

import (
	"context"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/wireless"
)

// Vendor is a controller vendor: its probes and its decoder.
type Vendor interface {
	ops.Probes
	DecodeContext(ctx context.Context, c capture.Capture) (*wireless.Snapshot, error)
}
