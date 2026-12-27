// Package controller resolves the command set, decoder and actions of a
// wireless controller. It performs no I/O. Callers supply a capture and
// decide which complete observations to publish.
package controller

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/vendors/h3c"
)

// H3C is the platform key for H3C wireless controllers.
const H3C = h3c.Platform

// Profile is the offline controller contract for inventory consumers.
// Requesting APs and radios issues a single read. DecodeContext returns
// partial evidence on an inconsistent total, and no snapshot on cancellation.
type Profile struct {
	vendor *h3c.Vendor
}

var errUnknown = errors.New("controller: unknown profile")

// Lookup returns a profile for a known platform. An unknown platform never
// falls back to commands for a different controller.
func Lookup(platform string) (Profile, bool) {
	return LookupIn(platform, nil)
}

// LookupIn uses loc to interpret yearless timestamps when the controller
// did not report its own timezone.
func LookupIn(platform string, loc *time.Location) (Profile, bool) {
	switch platform {
	case H3C:
		return Profile{vendor: h3c.New(h3c.Options{Location: loc})}, true
	default:
		return Profile{}, false
	}
}

// CollectCommands deduplicates the reads needed to cover the dimensions.
func (p Profile) CollectCommands(dims ...evidence.Dimension) []string {
	if p.vendor == nil {
		return nil
	}
	return p.vendor.CollectCommands(dims...)
}

// DecodeContext decodes inventory evidence. An unknown profile fails closed.
func (p Profile) DecodeContext(ctx context.Context, c capture.Capture) (*wireless.Snapshot, error) {
	if p.vendor == nil {
		return nil, errUnknown
	}
	return p.vendor.DecodeContext(ctx, c)
}

// Render returns the command, compensation and readback for a station action.
func (p Profile) Render(kind action.Kind, mac wireless.MAC) (action.Script, error) {
	if p.vendor == nil {
		return action.Script{}, errUnknown
	}
	return p.vendor.Render(kind, mac)
}

// Observe interprets readback from this controller profile.
func (p Profile) Observe(kind action.Kind, mac wireless.MAC, response string) (action.State, error) {
	if p.vendor == nil {
		return action.State{}, errUnknown
	}
	return p.vendor.Observe(kind, mac, response)
}
