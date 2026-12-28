package diagnose

import (
	"errors"
	"fmt"
	"slices"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
)

// Diagnoser explains one station layer by layer. It is immutable and safe
// for concurrent use.
type Diagnoser struct {
	t       Thresholds
	quality quality.Profile
	roaming roam.Params
	checks  []check
}

// check examines one aspect of a station and returns its findings.
type check func(d *Diagnoser, s *subject) []Finding

// subject is everything a check may consult about one station.
type subject struct {
	coverage evidence.Coverage
	index    *wireless.Index
	view     *wireless.ClientView
	snapshot *wireless.Snapshot
	quality  quality.Score
	sticky   roam.Sticky
	track    *roam.Track
}

// Options configures a Diagnoser.
type Options struct {
	Thresholds Thresholds
	Quality    quality.Profile
	Roaming    roam.Params
}

// DefaultOptions returns the default models.
func DefaultOptions() Options {
	return Options{Thresholds: DefaultThresholds(), Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()}
}

// New returns a diagnoser after validating every model.
func New(o Options) (*Diagnoser, error) {
	if err := errors.Join(o.Thresholds.Validate(), o.Quality.Validate(), o.Roaming.Validate()); err != nil {
		return nil, fmt.Errorf("diagnose: %w", err)
	}
	return &Diagnoser{t: o.Thresholds, quality: o.Quality.Clone(), roaming: o.Roaming, checks: []check{
		checkAssociation, checkRoaming, checkTrack,
		checkQuality, checkPHY,
		checkAccess, checkVLAN,
		checkAddress, checkConflicts,
		checkBlocked,
		checkAP, checkPolicy, checkEvidence,
	}}, nil
}

// Quality returns the diagnoser's quality model.
func (d *Diagnoser) Quality() quality.Profile { return d.quality.Clone() }

// Roaming returns the diagnoser's roaming parameters.
func (d *Diagnoser) Roaming() roam.Params { return d.roaming }

// Client diagnoses a station found in ix. track is the station's roaming
// history, or nil when none was collected. Findings are ordered by layer,
// then by decreasing level.
func (d *Diagnoser) Client(ix *wireless.Index, v *wireless.ClientView, track *roam.Track) Report {
	// Tracks can span controllers, but a different station's history
	// must never enter the report or influence sticky-client confidence.
	mismatch := track != nil && (track.MAC.IsZero() || track.MAC != v.Client.MAC)
	if mismatch {
		track = nil
	}
	s := &subject{index: ix, track: track}
	s.snapshot, _ = ix.ClientSnapshot(v.Client)
	if s.snapshot != nil {
		s.coverage = s.snapshot.Coverage()
		v = s.alignedView(v)
	}
	s.view = v
	s.quality = d.quality.Assess(quality.InputOf(v))
	if track != nil && !track.Insufficient {
		s.sticky = d.roaming.StickyTrack(ix, v, track)
	} else {
		s.sticky = d.roaming.Sticky(ix, v)
	}
	r := Report{
		Controller: v.Controller, MAC: v.Client.MAC, Signal: d.signal(v),
		Quality: s.quality, Sticky: s.sticky, Track: track, Findings: []Finding{},
	}
	if mismatch {
		r.Findings = append(r.Findings, newFinding(LayerAssociation, LevelInfo, CodeTrackSparse))
	}
	for _, c := range d.checks {
		r.Findings = append(r.Findings, c(d, s)...)
	}
	order := Layers()
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		if la, lb := slices.Index(order, a.Layer), slices.Index(order, b.Layer); la != lb {
			return la - lb
		}
		return int(b.Level) - int(a.Level)
	})
	for _, f := range r.Findings {
		r.Level = max(r.Level, f.Level)
	}
	return r
}

// A merged capture can contain several observation windows. Apply the
// same time check before scoring, roaming analysis and individual findings.
// Keep client measurements and the caller's unfiltered view intact.
func (s *subject) alignedView(v *wireless.ClientView) *wireless.ClientView {
	if v.AdmissionGap != "" {
		s.missing(v.AdmissionGap)
	}
	at := s.snapshot.Clients.ObservedAt
	if scope := s.snapshot.Station; scope != nil {
		at = scope.ObservedAt
	}
	unverifiedAP := v.AP != nil && !v.AP.Running() ||
		s.snapshot.AccessPoints.Status != evidence.StatusNotRequested && !wireless.SessionTimeVerified(at, s.snapshot.AccessPoints.ObservedAt)
	unverifiedBlock := s.snapshot.Blocked.Status != evidence.StatusNotRequested && !wireless.SessionTimeVerified(at, s.snapshot.Blocked.ObservedAt)
	// The two observations can each be near the client while being too far
	// apart from one another for a radio policy comparison.
	unverifiedPolicy := v.Config != nil && v.AP != nil && !wireless.SessionTimeVerified(s.snapshot.Configuration.ObservedAt, s.snapshot.AccessPoints.ObservedAt)
	// Preserve a same-MAC candidate for lookup without using it as proof
	// of authorization when we do not know the client's authenticator.
	unverifiedSession := v.Access == wireless.AccessUnknown && len(v.Sessions) > 0
	if !unverifiedAP && !unverifiedBlock && !unverifiedPolicy && !unverifiedSession {
		return v
	}
	view := *v
	if unverifiedSession {
		view.SessionStatus = wireless.SessionUnverified
	}
	if unverifiedAP {
		view.AP, view.Radio = nil, nil
		s.missing(wireless.DimensionAccessPoints)
	}
	if unverifiedPolicy {
		view.Config = nil
		s.missing(wireless.DimensionConfiguration)
	}
	if unverifiedBlock {
		view.Blocked = nil
		s.missing(wireless.DimensionBlocked)
	}
	return &view
}

func (d *Diagnoser) signal(v *wireless.ClientView) Signal {
	s := Signal{RSSI: v.Client.RSSI, ChannelUsageStatus: "missing"}
	if v.Radio != nil {
		s.NoiseFloor, _ = v.Radio.Noise()
		switch {
		case !v.Radio.OperationalKnown():
			s.ChannelUsageStatus = "unknown"
		case !v.Radio.Up:
			s.ChannelUsageStatus = "down"
		case v.Radio.Measured():
			s.ChannelUsage = new(v.Radio.Usage)
			s.ChannelUsageStatus = "measured"
		default:
			s.ChannelUsageStatus = "unknown"
		}
	}
	s.DBm, s.Estimated = v.SignalDBm()
	return s
}

// Report is the diagnosis of one station.
type Report struct {
	Controller wireless.Controller `json:"controller"`
	MAC        wireless.MAC        `json:"mac"`
	Signal     Signal              `json:"signal"`
	Quality    quality.Score       `json:"quality"`
	Sticky     roam.Sticky         `json:"sticky"`
	Track      *roam.Track         `json:"track,omitempty"`
	// Level is the highest level among the findings.
	Level    Level     `json:"level"`
	Findings []Finding `json:"findings"`
}

// Signal summarizes the radio link.
type Signal struct {
	RSSI int `json:"rssi"`
	// DBm is the estimated signal strength; Estimated reports whether the
	// noise floor was known.
	DBm                int    `json:"dbm,omitempty"`
	Estimated          bool   `json:"estimated"`
	NoiseFloor         int    `json:"noise_floor_dbm,omitempty"`
	ChannelUsage       *int   `json:"channel_usage_percent"`
	ChannelUsageStatus string `json:"channel_usage_status"`
}

// A damaged field can make one aspect of the diagnosis incomplete even
// when collection succeeded. Never change the original snapshot coverage.
func (s *subject) missing(dim evidence.Dimension) {
	if s.coverage.Status(dim) == evidence.StatusComplete {
		s.coverage = s.coverage.With(dim, evidence.StatusPartial)
	}
}

// checkEvidence reports dimensions whose evidence is incomplete, because
// an absent record there does not mean "not present".
func checkEvidence(_ *Diagnoser, s *subject) []Finding {
	if s.snapshot == nil {
		return nil
	}
	var out []Finding
	for _, dim := range []evidence.Dimension{
		wireless.DimensionClients, wireless.DimensionAccessPoints,
		wireless.DimensionDot1X, wireless.DimensionMAC, wireless.DimensionConfiguration,
		wireless.DimensionConflicts, wireless.DimensionBlocked, wireless.DimensionBSS,
	} {
		if st := s.coverage.Status(dim); st != evidence.StatusComplete && st != evidence.StatusNotRequested {
			finding := newFinding(LayerControl, LevelInfo, CodeEvidencePartial, dim)
			finding.Dimension = dim
			out = append(out, finding)
		}
	}
	return out
}
