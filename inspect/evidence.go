package inspect

import (
	"context"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/controller"
)

// sweep holds only the verified dimensions requested by this operation.
type sweep struct {
	recoveredConfiguration bool
	key                    string
	site                   string
	snapshot               *wireless.Snapshot
	byAP                   map[string]*wireless.AccessPoint
	refs                   map[evidence.Dimension]ObservationRef
	gaps                   []string
}

func (s *sweep) ids(dims ...evidence.Dimension) []string {
	ids := []string{}
	for _, d := range dims {
		if id := s.refs[d].ID; s.verified(d) {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *sweep) verified(d evidence.Dimension) bool {
	return s.refs[d].ID != "" && s.refs[d].Status.Complete()
}

func (p *Page[T]) record(s *sweep, dims []evidence.Dimension) {
	for _, d := range dims {
		ref := s.refs[d]
		if d == configDim && s.recoveredConfiguration {
			// Retain the historical coverage even for recovered declarations.
			ref.Status = evidence.StatusPartial
			p.gap("incomplete_configuration")
		}
		p.Observations = append(p.Observations, ref)
	}
	for _, gap := range s.gaps {
		p.gap(gap)
	}
}

// A proof must refer to exactly one physical output in the original order.
func command(m *environment.VerifiedMember, d evidence.Dimension, commands []string, mode readMode) (int, bool) {
	if len(commands) != 1 || m.Receipt.IdentityConflict() {
		return 0, false
	}
	index := -1
	for i, o := range m.Capture.Outputs {
		if o.Command != commands[0] {
			continue
		}
		if index >= 0 || !o.OK() || o.Identity == cache.IdentityMismatch || i >= len(m.Proofs) {
			return 0, false
		}
		index = i
	}
	if index < 0 {
		return 0, false
	}
	proof := m.Proofs[index]
	fresh := mode == collected || mode == corroborate
	if proof.Identity == cache.IdentityMismatch || proof.Failure != "" || proof.ObservedAt.IsZero() || proof.ObservedAt.After(time.Now()) ||
		!proof.Source.Available() || proof.Source == cache.SourceFallback || fresh && proof.Source != cache.SourceCollected {
		return 0, false
	}
	seen := false
	for _, v := range m.Receipt.Dimensions {
		if v.Dimension != d {
			continue
		}
		if seen || v.Identity == cache.IdentityMismatch || !v.MatchesCommand(commands[0]) || v.Commands[0] != proof {
			return 0, false
		}
		if !v.Status.Complete() && (mode != declarations || !controller.ReplayableConfiguration(m.Receipt, v)) {
			return 0, false
		}
		seen = true
	}
	return index, seen
}

type readMode uint8

const (
	allowReuse readMode = iota
	// Only standalone discovery can recover declarations. All joined checks
	// and assessments require complete original coverage.
	declarations
	collected
	corroborate
)

func (r *Reader) load(ctx context.Context, id, key string, dims []evidence.Dimension, mode readMode) (*sweep, error) {
	m, err := environment.PinnedMember(ctx, r.Path, r.ref(id), key)
	if err != nil {
		return nil, err
	}
	profile, ok := controller.LookupIn(m.Device.Platform, r.Location)
	if !ok || !r.permits(m.Device) || m.Receipt.DeviceKey() != key {
		return nil, environment.ErrReplayUnavailable
	}
	s := &sweep{key: key, site: m.Device.Site, refs: map[evidence.Dimension]ObservationRef{}}
	c := capture.Capture{Host: m.Device.Mgmt, DeviceKey: key}
	for _, d := range dims {
		ref := ObservationRef{CollectionID: id, DeviceKey: key, Dimension: d, Status: evidence.StatusNotRequested}
		for _, rec := range m.Receipt.Dimensions {
			if rec.Dimension == d {
				ref.Status = rec.Status
			}
		}
		if i, ok := command(&m, d, profile.CollectCommands(d), mode); ok {
			o := m.Capture.Outputs[i]
			if mode == declarations && ref.Status == evidence.StatusPartial {
				s.recoveredConfiguration = true
			}
			ref.Identity = m.Proofs[i].Identity
			if !ref.Identity.Valid() {
				ref.Identity = evidence.IdentityUnavailable
			}
			ref.ID, ref.Source, ref.ObservedAt = environment.ObservationID(id, key, i), m.Proofs[i].Source, o.RecordedAt.UTC()
			c.Outputs = append(c.Outputs, o)
		} else if ref.Status.Complete() {
			ref.Status = evidence.StatusFailed
		}
		s.refs[d] = ref
	}
	if mode == corroborate {
		s.align(&c)
	}
	s.snapshot, err = profile.DecodeContext(ctx, c)
	if err != nil {
		return nil, err
	}
	s.snapshot.Controller.Host = m.Device.Mgmt.String()
	for _, d := range dims {
		s.check(d)
	}
	return s, ctx.Err()
}

// A client diagnosis can only borrow corroborating observations near its
// original association. Do not let an older configuration affect decoding.
func (s *sweep) align(c *capture.Capture) {
	at := s.refs[wireless.DimensionClients].ObservedAt
	if at.IsZero() {
		return
	}
	c.Outputs = slices.DeleteFunc(c.Outputs, func(o capture.Output) bool { return !wireless.SessionTimeVerified(at, o.RecordedAt) })
	for d, ref := range s.refs {
		if ref.ID != "" && !wireless.SessionTimeVerified(at, ref.ObservedAt) {
			ref.ID, ref.Status = "", evidence.StatusPartial
			s.refs[d] = ref
			s.gaps = append(s.gaps, "observation_time_mismatch")
		}
	}
}

func (s *sweep) check(d evidence.Dimension) {
	ref := s.refs[d]
	if ref.ID != "" {
		status, _, issues := s.snapshot.Observed(d)
		ref.Status = status
		if len(issues) > 0 {
			s.gaps = append(s.gaps, "decode_warning_"+string(d))
		}
		if status.Complete() && s.snapshot.AmbiguousIdentity(d) {
			ref.Status = evidence.StatusPartial
			s.gaps = append(s.gaps, "ambiguous_"+string(d))
		}
		s.refs[d] = ref
	}
	if !ref.Status.Complete() {
		s.gaps = append(s.gaps, "incomplete_"+string(d))
	}
}

func facts[T any](ctx context.Context, r *Reader, q Query, dims []evidence.Dimension, project func(context.Context, *Page[T], *sweep) error) (Page[T], error) {
	return guarded(ctx, r, func(ctx context.Context) (Page[T], error) {
		p, err := newPage[T](r, q)
		if err != nil {
			return p, err
		}
		keys, err := r.members(ctx, q.CollectionID, q.DeviceKey)
		if err != nil {
			return p, err
		}
		p.Scope.Devices = len(keys)
		mode := allowReuse
		if len(dims) == 1 && dims[0] == configDim {
			mode = declarations
		}
		for _, key := range keys {
			s, err := r.load(ctx, q.CollectionID, key, dims, mode)
			if err != nil {
				return Page[T]{}, err
			}
			p.record(s, dims)
			if err := project(ctx, &p, s); err != nil {
				return Page[T]{}, err
			}
		}
		return p, ctx.Err()
	})
}
