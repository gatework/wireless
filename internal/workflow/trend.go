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

type observationTime struct {
	device    string
	dimension evidence.Dimension
	at        time.Time
}

// An observationReader owns one replay's probe definitions and de-duplication
// state. Timeline, mobility and fleet trends accept the same command evidence.
type observationReader struct {
	vendor Vendor
	admit  func(observationTime, evidence.Digest) (include bool, reason string)
}

// Station histories keep each distinct claim for ambiguity reporting.
func newObservationReader(v Vendor) observationReader {
	type key struct {
		poll   observationTime
		digest evidence.Digest
	}
	seen := map[key]bool{}
	return observationReader{vendor: v, admit: func(poll observationTime, digest evidence.Digest) (bool, string) {
		k := key{poll: poll, digest: digest}
		if seen[k] {
			return false, ""
		}
		seen[k] = true
		return true, ""
	}}
}

const conflictingPoll = "conflicting_observations"

// A trend cannot undo movements already attributed to an earlier batch.
// Retain one digest per physical poll, rejecting a second version instead of
// allowing acquisition order to choose which table supplies the transition.
func newTrendReader(v Vendor, start, end time.Time) observationReader {
	seen := map[observationTime]evidence.Digest{}
	return observationReader{vendor: v, admit: func(poll observationTime, digest evidence.Digest) (bool, string) {
		if previous, ok := seen[poll]; ok {
			if previous != digest && !poll.at.Before(start) && poll.at.Before(end) {
				return false, conflictingPoll
			}
			return false, ""
		}
		seen[poll] = digest
		return true, ""
	}}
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

// Do not admit the first copy before checking the entire receipt. A
// repeated dimension cannot establish a unique observation for this sweep.
func historyDimension(dims []cache.DimensionReceipt, name evidence.Dimension) (dim *cache.DimensionReceipt, duplicate bool) {
	for i := range dims {
		if dims[i].Dimension != name {
			continue
		}
		if dim != nil {
			return nil, true
		}
		dim = &dims[i]
	}
	return dim, false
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
	split := opts.End.Add(-opts.Window)
	scan := trendScan{start: split.Add(-opts.Window), end: opts.End, order: clientOrder{split: split}}
	digest, err := scan.fold(ctx, history, v, a)
	if err != nil {
		return trend.Report{}, err
	}
	if scan.order.regressed {
		// Exposure and movement counters may already include an earlier
		// transition through a late absence. Rebuild only in this case,
		// without retaining raw replies or counting either pass twice.
		a, err = trend.New(opts)
		if err != nil {
			return trend.Report{}, err
		}
		scan.replay = true
		again, err := scan.fold(ctx, history, v, a)
		if err != nil {
			return trend.Report{}, err
		}
		if digest != again {
			return trend.Report{}, errors.New("trend: history changed while checking observation order")
		}
	}
	r, err := a.ReportContext(ctx, slices.Sorted(maps.Keys(expected)))
	if err == nil && scan.order.regressed {
		scan.markPeriods(&r)
	}
	return r, err
}

type trendScan struct {
	start, end time.Time
	order      clientOrder
	replay     bool
}

// Movement gaps do not make the associated measurements skipped samples.
func (scan *trendScan) markPeriods(r *trend.Report) {
	r.Incomplete = true
	for p, sequence := range scan.order.sequences {
		if len(sequence.spans) == 0 {
			continue
		}
		period := &r.Current
		if p.previous {
			period = &r.Previous
		}
		if !slices.Contains(period.Reasons, "client_time_regression") {
			period.Reasons = append(period.Reasons, "client_time_regression")
		}
	}
}

func (scan *trendScan) fold(ctx context.Context, history History, v Vendor, a *trend.Analyzer) (evidence.Digest, error) {
	reader := newTrendReader(v, scan.start, scan.end)
	digest := evidence.NewHasher("wireless/trend-replay/v1")
	var batch []trend.Sample
	err := history.Walk(ctx, scan.start, scan.end, func(id string, at time.Time, d device.Device, c capture.Capture, r cache.Receipt) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(batch) > 0 && batch[0].Collection != id {
			if err := a.AddBatch(ctx, batch); err != nil {
				return err
			}
			clear(batch)
			batch = batch[:0]
		}
		key, err := historyKey(id, d, c, r)
		if err != nil {
			return err
		}
		c.Host = d.Mgmt
		s := trend.Sample{Collection: id, Controller: d.ID, DeviceKey: key, Site: d.Site, Attempt: at}
		if err := reader.decodeTrend(ctx, &s, d, c, r); err != nil {
			return err
		}
		scan.observe(&s, digest)
		// Client-only watches stay streaming. Once an AP claim arrives,
		// retain the remainder of this sweep for tunnel reconciliation.
		if len(batch) == 0 && (s.Snapshot == nil || len(s.Snapshot.AccessPoints.Facts) == 0) {
			return a.Add(ctx, s)
		}
		batch = append(batch, s)
		return nil
	})
	if err != nil {
		return "", err
	}
	if err := a.AddBatch(ctx, batch); err != nil {
		return "", err
	}
	return digest.Sum(), nil
}

func (scan *trendScan) observe(s *trend.Sample, digest *evidence.Hasher) {
	// The history source pins members for one walk. Cross-check the
	// effective inputs of both walks using already decoded table digests.
	var clients, aps evidence.Digest
	at := s.ClientsAt
	if s.Snapshot != nil {
		clients, aps = tableDigest(s.Snapshot.Clients), tableDigest(s.Snapshot.AccessPoints)
		// A partial response cannot supply measurements, but its verified
		// command time can still disprove the order of adjacent samples.
		if s.ClientGap && !s.Snapshot.Clients.ObservedAt.IsZero() {
			at = s.Snapshot.Clients.ObservedAt
		}
	}
	digest.String("collection", s.Collection).String("key", s.DeviceKey).String("controller", s.Controller).String("site", s.Site).
		Int("attempt", s.Attempt.UnixNano()).Int("client_time", at.UnixNano()).Int("ap_time", s.APsAt.UnixNano()).
		String("failure", s.Failure).Bool("gap", s.ClientGap).String("clients", string(clients)).String("aps", string(aps))
	if at.IsZero() || at.Before(scan.start) || !at.Before(scan.end) {
		return
	}
	if !scan.replay {
		scan.order.observe(s.DeviceKey, at)
	} else if scan.order.affected(s.DeviceKey, at) {
		// Gap attribution follows the command, even for an acquisition
		// that started in the previous comparison period.
		s.ClientGap, s.Attempt = true, at
	}
}

func (reader observationReader) decodeTrend(
	ctx context.Context,
	s *trend.Sample,
	d device.Device,
	c capture.Capture,
	r cache.Receipt,
) error {
	selected := capture.Capture{Host: c.Host, Prompt: c.Prompt, DeviceKey: s.DeviceKey}
	if controller.ReceiptFailure(r) != "" {
		s.Failure = "collection_failed"
		s.ClientGap = true
		return nil
	}
	for _, name := range [...]evidence.Dimension{wireless.DimensionClients, wireless.DimensionAccessPoints} {
		dim, duplicate := historyDimension(r.Dimensions, name)
		if dim == nil && !duplicate {
			continue
		}
		reason := "incomplete_dimension"
		if !duplicate {
			reason = reader.includeObservation(s, d, &selected, c, *dim)
		}
		if reason == conflictingPoll {
			return errors.New("trend: conflicting observations for the same controller, dimension and time")
		}
		if reason == "" {
			continue
		}
		s.Failure = reason
		if name == wireless.DimensionClients {
			s.ClientGap = true
		}
	}
	if len(selected.Outputs) == 0 {
		if r.Failure != "" {
			s.Failure = "collection_failed"
		}
		return nil
	}
	snap, err := reader.vendor.DecodeContext(ctx, selected)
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
	return ctx.Err()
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
	if dim.Status == evidence.StatusNotRequested || dim.Source == cache.SourceReused {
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
	poll := observationTime{device: dst.DeviceKey, dimension: dim.Dimension, at: dim.ObservedAt.UTC()}
	if include, reason := reader.admit(poll, evidence.DigestString(digests.String())); !include {
		return reason
	}
	dst.Outputs = append(dst.Outputs, outputs...)
	return ""
}
