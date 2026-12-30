package workflow

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/controller"
)

// Mode selects how queries use the cache.
type Mode = cache.Mode

// Cache modes.
const (
	ModeAuto    = cache.ModeAuto
	ModeLive    = cache.ModeLive
	ModeOffline = cache.ModeOffline
)

// Reasons a stale controller was not refreshed.
const (
	SkipNoCredentials = cache.SkipNoCredentials
	SkipBackoff       = cache.SkipBackoff
	SkipOffline       = cache.SkipOffline
	// SkipNotConfigured marks a cached controller that is no longer a
	// target.
	SkipNotConfigured cache.Skip = "not_configured"
)

// Policy is the wireless cache policy.
type Policy struct {
	Mode       Mode
	TTL        map[evidence.Dimension]time.Duration
	DefaultTTL time.Duration
	// Timeout bounds one controller. The caller owns the whole request deadline.
	Timeout time.Duration
	// RetryAfter is the back-off after a failed refresh.
	RetryAfter time.Duration
}

// DimensionTTL applies the same class assignment to defaults, explicit
// environment limits and scheduled sampling.
func DimensionTTL(dim evidence.Dimension, fast, runtime, config time.Duration) time.Duration {
	switch dim {
	case wireless.DimensionClients, wireless.DimensionDot1X, wireless.DimensionMAC:
		return fast
	case wireless.DimensionConfiguration:
		return config
	default:
		return runtime
	}
}

// DefaultPolicy uses Gatework's fast, runtime and configuration windows.
func DefaultPolicy() Policy {
	ttl := make(map[evidence.Dimension]time.Duration)
	for _, dim := range wireless.Dimensions() {
		ttl[dim] = DimensionTTL(dim, bootstrap.DefaultFastTTL, bootstrap.DefaultRuntimeTTL, bootstrap.DefaultConfigTTL)
	}
	return Policy{
		Mode: ModeAuto, TTL: ttl, DefaultTTL: bootstrap.DefaultRuntimeTTL,
		Timeout: 45 * time.Second, RetryAfter: bootstrap.DefaultRetryAfter,
	}
}

// Cache returns the netops cache policy.
func (p Policy) Cache() cache.Policy {
	return cache.Policy{Mode: p.Mode, TTL: maps.Clone(p.TTL), DefaultTTL: p.DefaultTTL, Backoff: p.RetryAfter}
}

// Validate checks the policy.
func (p Policy) Validate() error {
	if p.Timeout <= 0 {
		return fmt.Errorf("workflow: invalid cache timeout")
	}
	if err := p.Cache().Validate(); err != nil {
		return fmt.Errorf("workflow: %w", err)
	}
	return nil
}

// RefreshRequest brings the cache up to the policy for the targets.
type RefreshRequest struct {
	// CachedOnly are historical controllers outside the live inventory.
	CachedOnly []device.Device
	Targets    []device.Device
	Dimensions []evidence.Dimension
	Vendor     Vendor
	// Dialer is nil without credentials; stale data is then reused.
	Dialer    ops.Dialer
	Cache     Store
	Sightings Sightings
	Policy    Policy
	Workers   int
	Events    batch.Events[capture.Capture]
	Now       func() time.Time
}

// Freshness tells how current the data behind a result is.
type Freshness struct {
	Roaming     []RoamEvidence        `json:"roaming,omitempty"`
	Mode        Mode                  `json:"mode"`
	Controllers []ControllerFreshness `json:"controllers"`
}

// RoamEvidence records the time basis and completeness of a controller's
// station-specific history, including missing commands and empty time windows.
type RoamEvidence struct {
	Controller  string       `json:"controller"`
	MAC         wireless.MAC `json:"mac"`
	Status      string       `json:"status"`
	ObservedAt  time.Time    `json:"observed_at,omitzero"`
	WindowStart time.Time    `json:"window_start,omitzero"`
	Records     int          `json:"records"`
}

// DimensionEvidence separates publication, the last attempt and the observation
// it can support. Fallback identifies a historical reference only.
type DimensionEvidence struct {
	Dimension evidence.Dimension `json:"dimension"`
	AttemptID string             `json:"attempt_id"`
	AttemptAt time.Time          `json:"attempt_at"`
	Status    evidence.Status    `json:"status"`
	Source    cache.Source       `json:"source"`
	// ObservedSource belongs to CollectionID. Source describes AttemptID,
	// which may refer to an older sample published later.
	ObservedSource cache.Source `json:"-"`
	CollectionID   string       `json:"collection_id,omitempty"`
	ObservedAt     time.Time    `json:"observed_at,omitzero"`
	Fallback       bool         `json:"fallback"`
}

// ControllerFreshness is the freshness of one controller.
type ControllerFreshness struct {
	cache.Freshness

	Evidence []DimensionEvidence `json:"dimension_evidence,omitempty"`

	Host        string    `json:"host"`
	DeviceKey   string    `json:"device_key"`
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	PublishedAt time.Time `json:"published_at,omitzero"`
}

func controllerFreshness(fr cache.Freshness) ControllerFreshness {
	row := ControllerFreshness{Host: fr.Device.Mgmt.String(), DeviceKey: cache.DeviceKey(fr.Device, fr.Device.Labels["view"]), Freshness: fr}
	if fr.Receipt != nil {
		row.LastAttempt = fr.Receipt.LastAttempt
	}
	return row
}

// A successful command can still contain an incomplete table. NetOps
// supplies just the requested commands and checks identity and TTL separately.
func decodedTables(ctx context.Context, v Vendor, c capture.Capture, dims []evidence.Dimension) (map[evidence.Dimension]bool, error) {
	if c.Empty() {
		return nil, ctx.Err()
	}
	snap, err := v.DecodeContext(ctx, c)
	if err != nil {
		return nil, err
	}
	valid := make(map[evidence.Dimension]bool, len(dims))
	for _, dim := range dims {
		status, _, _ := snap.Observed(dim)
		valid[dim] = status.Complete()
	}
	return valid, ctx.Err()
}

type freshObserver struct {
	vendor    Vendor
	sightings Sightings
	dims      []evidence.Dimension

	// Live reads deliver the exact capture passed to the hook. Only retain
	// its summary until export. NetOps may stream the next group meanwhile.
	mu   sync.Mutex
	live map[string]map[evidence.Dimension]DimensionSummary
}

// Validate only newly answered commands. Other requested tables may be
// reused from cache. Report decode failures before NetOps records success
// so repeated automatic queries respect the controller's retry backoff.
func (o *freshObserver) observe(ctx context.Context, d device.Device, fresh capture.Capture) error {
	snap, err := o.vendor.DecodeContext(ctx, fresh)
	if err != nil {
		return err
	}
	if o.live != nil {
		decoded := summarize(snap, o.dims)
		o.mu.Lock()
		o.live[d.ID] = decoded
		o.mu.Unlock()
	}
	err = recordSightings(ctx, d, snap, o.sightings)
	for _, dim := range o.dims {
		status, _, _ := snap.Observed(dim)
		if status.Complete() {
			continue
		}
		for _, cmd := range ops.Commands(o.vendor, d, []evidence.Dimension{dim}) {
			if _, answered := fresh.Answer(cmd); answered {
				return errors.Join(err, failure.New(failure.CodeIncomplete, string(dim)))
			}
		}
	}
	return err
}

// Refresh returns the evidence and receipts selected by NetOps for this query.
func Refresh(ctx context.Context, r RefreshRequest) ([]capture.Capture, Freshness, error) {
	dims := dimensions(r.Dimensions)
	observer := freshObserver{vendor: r.Vendor, sightings: r.Sightings, dims: dims}
	req := ops.RefreshRequest{
		Devices: r.Targets, Dimensions: dims, Probes: r.Vendor,
		Dialer: r.Dialer, Snapshots: r.Cache, Policy: r.Policy.Cache(), RequireIdentity: r.Policy.Mode == ModeLive,
		Workers: r.Workers, Timeout: r.Policy.Timeout, Events: r.Events, Now: r.Now, OnCapture: observer.observe,
	}
	// Without a dialer we can only report the available evidence, including
	// usable rows from a partial table.
	if r.Dialer != nil && r.Policy.Mode == ModeAuto {
		req.Eligible = func(ctx context.Context, _ device.Device, c capture.Capture) (map[evidence.Dimension]bool, error) {
			return decodedTables(ctx, r.Vendor, c, dims)
		}
	}
	var captures []capture.Capture
	f := Freshness{Mode: r.Policy.Mode, Controllers: []ControllerFreshness{}}
	consume := func(group ops.Refreshed) error {
		// A cache entry may have the intended device key but carry an
		// explicit mismatch for the session that supplied the replies.
		rejected := make(map[netip.Addr]bool)
		for _, fr := range group.Freshness {
			if fr.Receipt != nil && controller.ReceiptFailure(*fr.Receipt) == failure.CodeDrifted {
				rejected[fr.Device.Mgmt] = true
				receipt := fr.Receipt.Clone()
				receipt.Failure = failure.CodeDrifted
				fr.Receipt, fr.Failure = &receipt, receipt.Failure
			}
			f.Controllers = append(f.Controllers, controllerFreshness(fr))
		}
		for _, c := range group.Captures {
			if !rejected[c.Host] {
				captures = append(captures, c)
			}
		}
		return nil
	}
	err := ops.Read(ctx, req, consume)
	if err != nil || len(r.CachedOnly) == 0 || r.Policy.Mode == ModeLive {
		return captures, f, err
	}

	// Legacy caches can include controllers no longer in inventory. Read
	// only these extra hosts, without making them eligible for a refresh.
	req.Devices, req.Dialer, req.Policy.Mode = r.CachedOnly, nil, ModeOffline
	err = ops.Read(ctx, req, func(group ops.Refreshed) error {
		for i := range group.Freshness {
			if len(group.Freshness[i].Stale) != 0 {
				group.Freshness[i].Skipped = SkipNotConfigured
			}
		}
		return consume(group)
	})
	slices.SortFunc(captures, func(a, b capture.Capture) int { return a.Host.Compare(b.Host) })
	slices.SortFunc(f.Controllers, func(a, b ControllerFreshness) int { return a.Device.Mgmt.Compare(b.Device.Mgmt) })
	return captures, f, err
}

// SnapshotFreshness describes coverage of an immutable snapshot, including
// configured controllers for which the snapshot contains no evidence.
func SnapshotFreshness(v Vendor, policy Policy, targets []device.Device, captures []capture.Capture, dims []evidence.Dimension, now time.Time) Freshness {
	members := make(map[netip.Addr]device.Device, len(targets))
	for _, d := range targets {
		members[d.Mgmt] = d
	}
	byHost := make(map[netip.Addr]capture.Capture, len(captures))
	for _, c := range captures {
		byHost[c.Host] = c
		if _, ok := members[c.Host]; !ok {
			members[c.Host] = device.Device{Mgmt: c.Host}.Normalize()
		}
	}
	dims = dimensions(dims)
	p := policy.Cache()
	p.Mode = ModeOffline
	result := Freshness{Mode: ModeOffline, Controllers: []ControllerFreshness{}}
	for host, d := range members {
		e := cache.Entry{Device: d, Recorded: ops.Recorded(v, d, byHost[host], dims)}
		f := p.Fresh(now, e, dims, p.Decide(now, e, dims), false)
		// Fixed snapshots have no polling state. Do not serialize a moving
		// wall-clock age into otherwise reproducible evidence.
		for i := range f.Windows {
			f.Windows[i].Age = ""
		}
		c := byHost[host]
		source := cache.SourceStored
		if c.Empty() {
			source = cache.SourceUnavailable
		}
		receipt := ops.Receipt(d, v, dims, c, source, nil)
		receipt.Stored = !c.Empty()
		if c.Empty() {
			receipt.Failure = failure.CodeIncomplete
			f.Failure = receipt.Failure
		}
		f.Receipt = &receipt
		result.Controllers = append(result.Controllers, controllerFreshness(f))
	}
	slices.SortFunc(result.Controllers, func(a, b ControllerFreshness) int {
		return a.Device.Mgmt.Compare(b.Device.Mgmt)
	})
	return result
}

// RecordedAt returns when dimension d of capture c was last answered.
func RecordedAt(v Vendor, c capture.Capture, d evidence.Dimension) (time.Time, bool) {
	at, ok := ops.Recorded(v, device.Device{Mgmt: c.Host}, c, []evidence.Dimension{d})[d]
	return at, ok
}

// Reconcile lowers transport coverage when decoding found incomplete facts.
func (f *Freshness) Reconcile(ix *wireless.Index) {
	for _, row := range f.Controllers {
		if snap, ok := ix.Snapshot(row.Host); ok && row.Receipt != nil {
			reconcileDecodedDimensions(row.Receipt, summarize(snap, wireless.Dimensions()))
		}
	}
}

// IncludeMissing makes absent controllers visible to rules as unavailable
// evidence. A placeholder must never participate in station resolution.
func (f *Freshness) IncludeMissing(ix *wireless.Index) *wireless.Index {
	var snaps []*wireless.Snapshot
	for _, row := range f.Controllers {
		if _, ok := ix.Snapshot(row.Host); ok {
			continue
		}
		if snaps == nil {
			snaps = ix.Snapshots()
		}
		snaps = append(snaps, wireless.NewSnapshot(wireless.Controller{Host: row.Host, Name: row.Device.Name}, time.Time{}))
	}
	if snaps == nil {
		return ix
	}
	return wireless.NewIndex(snaps...)
}

// TunnelSources identifies original observations independently of later
// attempts at other dimensions. A nearby cache timestamp cannot prove that
// two commands came from the same request.
func (f *Freshness) TunnelSources() map[string]wireless.TunnelSource {
	result := make(map[string]wireless.TunnelSource, len(f.Controllers))
	for _, row := range f.Controllers {
		result[row.Host] = wireless.TunnelSource{
			APs:     row.batchFor(wireless.DimensionAccessPoints),
			Clients: row.batchFor(wireless.DimensionClients),
		}
	}
	return result
}

func (row *ControllerFreshness) batchFor(dim evidence.Dimension) string {
	var id string
	for _, d := range row.Evidence {
		if d.Dimension != dim {
			continue
		}
		if id != "" || !d.collectedObservation() {
			return ""
		}
		id = "collection/" + d.CollectionID
	}
	if len(row.Evidence) > 0 || row.Receipt == nil {
		return id
	}
	for _, d := range row.Receipt.Dimensions {
		if d.Dimension != dim {
			continue
		}
		if id != "" || !d.Status.Complete() || d.Source != cache.SourceCollected || d.HasFallback() || d.Identity == cache.IdentityMismatch {
			return ""
		}
		id = "live"
	}
	return id
}

// A late live attempt cannot vouch for an independently reused answer.
// A receipt without a separate source can attest only its own observation.
func (d *DimensionEvidence) collectedObservation() bool {
	if d.Fallback || !d.Status.Complete() || d.Source != cache.SourceCollected || d.CollectionID == "" {
		return false
	}
	if d.ObservedSource == "" {
		return d.AttemptID == d.CollectionID
	}
	return d.ObservedSource == cache.SourceCollected
}
