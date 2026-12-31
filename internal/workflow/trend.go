package workflow

import (
	"cmp"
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
	scope := slices.Sorted(maps.Keys(expected))
	a, err := trend.NewScoped(opts, scope)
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
		a, err = trend.NewScoped(opts, scope)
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
		in := trendInput{Collection: id, Controller: d.ID, DeviceKey: key, Site: d.Site, Attempt: at}
		if err := reader.decodeTrend(ctx, &in, d, c, r); err != nil {
			return err
		}
		scan.observe(&in, digest)
		if err := scan.recordAPGap(ctx, a, &in, at); err != nil {
			return err
		}
		s := in.Sample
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

// A verified partial table can date a gap but cannot supply a measurement.
type tableGap struct {
	reason string
	at     time.Time
}

type trendInput struct {
	trend.Sample
	clients, aps tableGap
}

// Count a skipped member once per period. An AP failure in a different
// period must never shift a station continuity gap.
func (scan *trendScan) recordAPGap(ctx context.Context, a *trend.Analyzer, s *trendInput, started time.Time) error {
	if s.aps.reason == "" {
		return nil
	}
	at := cmp.Or(s.aps.at, started)
	switch {
	case !s.ClientGap:
		s.Attempt, s.Failure = at, s.aps.reason
	case !scan.samePeriod(at, s.Attempt):
		return a.Add(ctx, trend.Sample{
			Collection: s.Collection, Controller: s.Controller, DeviceKey: s.DeviceKey,
			Site: s.Site, Attempt: at, Failure: s.aps.reason,
		})
	case s.Failure == "":
		s.Failure = s.aps.reason
	}
	return nil
}

func (scan *trendScan) samePeriod(a, b time.Time) bool {
	return a.Before(scan.start) == b.Before(scan.start) && a.Before(scan.order.split) == b.Before(scan.order.split) &&
		a.Before(scan.end) == b.Before(scan.end)
}

func (scan *trendScan) observe(s *trendInput, digest *evidence.Hasher) {
	// The history source pins members for one walk. Cross-check the
	// effective inputs of both walks using already decoded table digests.
	var clients, aps evidence.Digest
	at := cmp.Or(s.clients.at, s.ClientsAt)
	if s.Snapshot != nil {
		clients, aps = tableDigest(s.Snapshot.Clients), tableDigest(s.Snapshot.AccessPoints)
	}
	digest.String("collection", s.Collection).String("key", s.DeviceKey).String("controller", s.Controller).String("site", s.Site).
		Int("attempt", s.Attempt.UnixNano()).Int("client_time", at.UnixNano()).Int("ap_time", s.APsAt.UnixNano()).
		String("client_failure", s.clients.reason).String("ap_failure", s.aps.reason).Int("ap_gap", s.aps.at.UnixNano()).
		String("failure", s.Failure).String("clients", string(clients)).String("aps", string(aps))
	if s.clients.reason != "" {
		s.ClientGap, s.Failure, s.Attempt = true, s.clients.reason, cmp.Or(s.clients.at, s.Attempt)
	}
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
	s *trendInput,
	d device.Device,
	c capture.Capture,
	r cache.Receipt,
) error {
	selected := capture.Capture{Host: c.Host, Prompt: c.Prompt, DeviceKey: s.DeviceKey}
	if controller.ReceiptFailure(r) != "" {
		s.clients.reason = "collection_failed"
		return nil
	}
	for _, name := range [...]evidence.Dimension{wireless.DimensionClients, wireless.DimensionAccessPoints} {
		dim, duplicate := historyDimension(r.Dimensions, name)
		if dim == nil && !duplicate {
			continue
		}
		gap := tableGap{reason: "incomplete_dimension"}
		if !duplicate {
			gap = reader.includeObservation(&s.Sample, d, &selected, c, *dim)
		}
		if gap.reason == conflictingPoll {
			return errors.New("trend: conflicting observations for the same controller, dimension and time")
		}
		if name == wireless.DimensionClients {
			s.clients = gap
		} else {
			s.aps = gap
		}
	}
	if len(selected.Outputs) == 0 {
		if r.Failure != "" && s.clients.reason == "" && s.aps.reason == "" {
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
		s.clients = tableGap{reason: "incomplete_clients", at: s.ClientsAt}
		s.ClientsAt = time.Time{}
	}
	if !s.APsAt.IsZero() && !snap.AccessPoints.Status.Complete() {
		s.aps = tableGap{reason: "incomplete_aps", at: s.APsAt}
		s.APsAt = time.Time{}
	}
	return ctx.Err()
}

func (reader observationReader) includeObservation(s *trend.Sample, d device.Device, dst *capture.Capture, c capture.Capture, dim cache.DimensionReceipt) tableGap {
	n := len(dst.Outputs)
	if gap := reader.selectObservation(d, dst, c, dim); gap.reason != "" || len(dst.Outputs) == n {
		return gap
	}
	if dim.Dimension == wireless.DimensionClients {
		s.ClientsAt = dim.ObservedAt.UTC()
	} else {
		s.APsAt = dim.ObservedAt.UTC()
	}
	return tableGap{}
}

// selectObservation admits a new sample only when every command agrees
// with the receipt and the sample has not already been counted.
func (reader observationReader) selectObservation(d device.Device, dst *capture.Capture, c capture.Capture, dim cache.DimensionReceipt) tableGap {
	if dim.Status == evidence.StatusNotRequested || dim.Source == cache.SourceReused {
		return tableGap{}
	}
	if dim.Source != cache.SourceCollected || dim.Identity == cache.IdentityMismatch ||
		dim.ObservedAt.IsZero() || len(dim.Commands) == 0 ||
		(!dim.Status.Complete() && dim.Status != evidence.StatusPartial) {
		return tableGap{reason: "incomplete_dimension"}
	}
	// The decoder chooses tables by command, not by receipt dimension. Without
	// this check a valid client reply listed under an unrelated dimension
	// could manufacture an association or a negative observation.
	expected := ops.Commands(reader.vendor, d, []evidence.Dimension{dim.Dimension})
	if !slices.EqualFunc(expected, dim.Commands, func(want string, got cache.CommandReceipt) bool {
		return want == got.Command
	}) {
		return tableGap{reason: "missing_command"}
	}
	var outputs []capture.Output
	var digests strings.Builder
	var oldest time.Time
	for _, cmd := range dim.Commands {
		o, ok := c.Answer(cmd.Command)
		if !ok || cmd.Failure != "" || cmd.Source != cache.SourceCollected || o.RecordedAt.IsZero() ||
			cmd.Identity == cache.IdentityMismatch || o.Identity != cmd.Identity || o.CollectionID != cmd.CollectionID ||
			o.Digest() != cmd.Digest || !o.RecordedAt.Equal(cmd.ObservedAt) {
			return tableGap{reason: "missing_command"}
		}
		if oldest.IsZero() || o.RecordedAt.Before(oldest) {
			oldest = o.RecordedAt
		}
		outputs = append(outputs, o)
		digests.WriteString(string(cmd.Digest))
	}
	if !oldest.Equal(dim.ObservedAt) {
		return tableGap{reason: "incomplete_dimension"}
	}
	if !dim.Status.Complete() {
		// Only a verified command can move a gap across a window boundary.
		// Do not decode or admit its partial contents into the poll index.
		return tableGap{reason: "incomplete_dimension", at: oldest.UTC()}
	}
	poll := observationTime{device: dst.DeviceKey, dimension: dim.Dimension, at: dim.ObservedAt.UTC()}
	if include, reason := reader.admit(poll, evidence.DigestString(digests.String())); !include {
		return tableGap{reason: reason}
	}
	dst.Outputs = append(dst.Outputs, outputs...)
	return tableGap{}
}
