package workflow

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/trend"
)

// History visits verified members in acquisition order. It has no refresh
// operation or device transport.
type History interface {
	Walk(ctx context.Context, start, end time.Time, visit func(id string, at time.Time, d device.Device, c capture.Capture, r cache.Receipt) error) error
}

type observationKey struct {
	device    string
	dimension evidence.Dimension
	at        time.Time
	digest    evidence.Digest
}

// An observationReader owns one replay's probe definitions and de-duplication
// state. Timeline, mobility and fleet trends accept the same command evidence.
type observationReader struct {
	vendor Vendor
	seen   map[observationKey]bool
}

func newObservationReader(v Vendor) observationReader {
	return observationReader{vendor: v, seen: map[observationKey]bool{}}
}

// historyKey validates the member envelope before selecting any commands.
// A management address alone cannot distinguish two views or replacements.
func historyKey(id string, d device.Device, c capture.Capture, r cache.Receipt) (string, error) {
	key := cache.DeviceKey(d, d.Labels["view"])
	if id == "" || !d.Mgmt.IsValid() || r.DeviceKey() != key || c.DeviceKey != "" && c.DeviceKey != key ||
		c.Host.IsValid() && c.Host.Unmap() != d.Mgmt.Unmap() || r.Identity == cache.IdentityMismatch {
		return "", errors.New("wireless: inconsistent history member identity")
	}
	return key, nil
}

// Trend replays only complete, independently observed tables. Neither
// max-age reuse nor a fallback after a failed probe is a new observation.
func Trend(ctx context.Context, history History, v Vendor, opts trend.Options, expected map[string]bool) (trend.Report, error) {
	if err := ctx.Err(); err != nil {
		return trend.Report{}, err
	}
	a, err := trend.New(opts)
	if err != nil {
		return trend.Report{}, err
	}
	start := opts.End.Add(-opts.Window).Add(-opts.Window)
	reader := newObservationReader(v)
	err = history.Walk(ctx, start, opts.End, func(id string, at time.Time, d device.Device, c capture.Capture, r cache.Receipt) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		key, err := historyKey(id, d, c, r)
		if err != nil {
			return err
		}
		c.Host = d.Mgmt
		s := trend.Sample{Collection: id, Controller: d.ID, DeviceKey: key, Site: d.Site, Attempt: at}
		selected := reader.selectTables(&s, d, c, r)
		if len(selected.Outputs) > 0 {
			snap, err := v.DecodeContext(ctx, selected)
			if err != nil {
				return err
			}
			s.Snapshot = snap
			if !s.ClientsAt.IsZero() && !snap.Clients.Status.Complete() {
				s.ClientsAt = time.Time{}
				s.Failure = "incomplete_clients"
				s.ClientGap = true
			}
			if !s.APsAt.IsZero() && !snap.AccessPoints.Status.Complete() {
				s.APsAt = time.Time{}
				s.Failure = "incomplete_aps"
			}
		}
		return a.Add(ctx, s)
	})
	if err != nil {
		return trend.Report{}, err
	}
	if err := ctx.Err(); err != nil {
		return trend.Report{}, err
	}
	return a.ReportContext(ctx, slices.Sorted(maps.Keys(expected)))
}

func (reader observationReader) selectTables(s *trend.Sample, d device.Device, c capture.Capture, r cache.Receipt) capture.Capture {
	selected := capture.Capture{Host: c.Host, Prompt: c.Prompt, DeviceKey: s.DeviceKey}
	if controller.ReceiptFailure(r) != "" {
		s.Failure = "collection_failed"
		s.ClientGap = true
		return selected
	}
	for _, dim := range r.Dimensions {
		if dim.Dimension != wireless.DimensionClients && dim.Dimension != wireless.DimensionAccessPoints {
			continue
		}
		if reason := reader.includeObservation(s, d, &selected, c, dim); reason != "" {
			s.Failure = reason
			if dim.Dimension == wireless.DimensionClients {
				s.ClientGap = true
			}
		}
	}
	if len(selected.Outputs) == 0 && r.Failure != "" {
		s.Failure = "collection_failed"
	}
	return selected
}

func (reader observationReader) includeObservation(s *trend.Sample, d device.Device, dst *capture.Capture, c capture.Capture, dim cache.DimensionReceipt) string {
	n := len(dst.Outputs)
	if reason := reader.selectObservation(d, dst, c, dim); reason != "" || len(dst.Outputs) == n {
		return reason
	}
	if dim.Dimension == wireless.DimensionClients {
		s.ClientsAt = dim.ObservedAt.UTC()
	} else {
		s.APsAt = dim.ObservedAt.UTC()
	}
	return ""
}

// selectObservation admits a new sample only when every command agrees
// with the receipt and the sample has not already been counted.
func (reader observationReader) selectObservation(d device.Device, dst *capture.Capture, c capture.Capture, dim cache.DimensionReceipt) string {
	if dim.Source == cache.SourceReused {
		return ""
	}
	if dim.Source != cache.SourceCollected || dim.Identity == cache.IdentityMismatch || !dim.Status.Complete() || dim.ObservedAt.IsZero() || len(dim.Commands) == 0 {
		return "incomplete_dimension"
	}
	// The decoder chooses tables by command, not by receipt dimension. Without
	// this check a valid client reply listed under an unrelated dimension
	// could manufacture an association or a negative observation.
	expected := ops.Commands(reader.vendor, d, []evidence.Dimension{dim.Dimension})
	if !slices.EqualFunc(expected, dim.Commands, func(want string, got cache.CommandReceipt) bool {
		return want == got.Command
	}) {
		return "missing_command"
	}
	var outputs []capture.Output
	var digests strings.Builder
	var oldest time.Time
	for _, cmd := range dim.Commands {
		o, ok := c.Answer(cmd.Command)
		if !ok || cmd.Failure != "" || cmd.Source != cache.SourceCollected || o.RecordedAt.IsZero() ||
			cmd.Identity == cache.IdentityMismatch || o.Identity != cmd.Identity || o.CollectionID != cmd.CollectionID ||
			o.Digest() != cmd.Digest || !o.RecordedAt.Equal(cmd.ObservedAt) {
			return "missing_command"
		}
		if oldest.IsZero() || o.RecordedAt.Before(oldest) {
			oldest = o.RecordedAt
		}
		outputs = append(outputs, o)
		digests.WriteString(string(cmd.Digest))
	}
	if !oldest.Equal(dim.ObservedAt) {
		return "incomplete_dimension"
	}
	key := observationKey{dst.DeviceKey, dim.Dimension, dim.ObservedAt.UTC(), evidence.DigestString(digests.String())}
	if reader.seen[key] {
		return ""
	}
	reader.seen[key] = true
	dst.Outputs = append(dst.Outputs, outputs...)
	return ""
}
