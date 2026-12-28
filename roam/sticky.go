package roam

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/gatework/wireless"
)

// ErrInvalidParams reports unusable roaming parameters.
var ErrInvalidParams = errors.New("roam: invalid parameters")

// Params tune the roaming analysis.
type Params struct {
	// StickyRSSI is the RSSI below which a station that does not roam is
	// suspected sticky, unless the radio's anti-sticky threshold says
	// otherwise.
	StickyRSSI int `yaml:"sticky_rssi" json:"sticky_rssi"`
	// Dwell is how long a weak station must stay associated to count.
	Dwell time.Duration `yaml:"dwell" json:"dwell"`
	// Window is the ping-pong window: A→B→A within it is ping-pong.
	Window time.Duration `yaml:"window" json:"window"`
	// Burst roams within an hour among at most BurstAPs APs is ping-pong
	// too, even without a strict A→B→A.
	Burst    int `yaml:"burst" json:"burst"`
	BurstAPs int `yaml:"burst_aps" json:"burst_aps"`
	// EdgeLow and EdgeHigh bound the marginal RSSI band in which two
	// overlapping cells keep handing a station back and forth.
	EdgeLow  int `yaml:"edge_low" json:"edge_low"`
	EdgeHigh int `yaml:"edge_high" json:"edge_high"`
	// AreaPattern, when set, extracts an area such as a floor from AP
	// names with its first non-empty capture group, for example
	// "^(\\d+F)" for "6FAP01". Neighbours are then APs of the same area
	// rather than of the whole AP group, which may span a building.
	AreaPattern string `yaml:"area_pattern" json:"area_pattern,omitempty"`
}

// DefaultParams returns field-tested defaults.
func DefaultParams() Params {
	return Params{
		StickyRSSI: 25, Dwell: 5 * time.Minute,
		Window: 10 * time.Minute, Burst: 6, BurstAPs: 3,
		EdgeLow: 15, EdgeHigh: 25,
	}
}

// Validate rejects non-positive values and an empty edge band.
func (p Params) Validate() error {
	if p.StickyRSSI <= 0 || p.Dwell < 0 || p.Window <= 0 || p.Burst < 2 || p.BurstAPs < 2 || p.EdgeLow >= p.EdgeHigh {
		return ErrInvalidParams
	}
	if p.AreaPattern != "" {
		re, err := regexp.Compile(p.AreaPattern)
		if err != nil {
			return fmt.Errorf("%w: area_pattern: %w", ErrInvalidParams, err)
		}
		if re.NumSubexp() == 0 {
			return fmt.Errorf("%w: area_pattern needs a capture group", ErrInvalidParams)
		}
	}
	return nil
}

// Confidence ranks how sure a suspicion is.
type Confidence uint8

// Confidences.
const (
	ConfidenceNone Confidence = iota
	ConfidenceLow
	ConfidenceMedium
	ConfidenceHigh
)

var confidenceNames = [...]string{ConfidenceNone: "none", ConfidenceLow: "low", ConfidenceMedium: "medium", ConfidenceHigh: "high"}

// String returns the confidence name.
func (c Confidence) String() string {
	if int(c) < len(confidenceNames) {
		return confidenceNames[c]
	}
	return fmt.Sprintf("Confidence(%d)", uint8(c))
}

// Word returns the operator-facing word.
func (c Confidence) Word() string {
	if int(c) < len(confidenceWords) {
		return confidenceWords[c]
	}
	return ""
}

// MarshalText encodes c as its name.
func (c Confidence) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// Reason explains part of a sticky verdict.
type Reason string

// Reasons.
const (
	ReasonWeakAndStaying Reason = "weak_and_staying"
	ReasonNoBTM          Reason = "client_no_btm"
	ReasonLongDwell      Reason = "long_dwell"
	ReasonVeryWeak       Reason = "very_weak"
	ReasonBetterAPSeen   Reason = "better_ap_seen"
	ReasonSSIDNoBTM      Reason = "ssid_no_btm"
	ReasonNoAntiSticky   Reason = "radio_no_anti_sticky"
	ReasonNoAlternative  Reason = "no_alternative_ap"
)

// Word returns the operator-facing explanation.
func (r Reason) Word() string { return reasonWords[r] }

// Sticky is the verdict on one station.
type Sticky struct {
	Suspected  bool       `json:"suspected"`
	Confidence Confidence `json:"confidence"`
	Reasons    []Reason   `json:"reasons,omitempty"`
	// Threshold is the RSSI the verdict used.
	Threshold int `json:"threshold"`
	// Alternatives counts other running APs nearby: in the same area when
	// an area pattern is configured, otherwise in the same AP group.
	Alternatives int `json:"alternatives"`
	// Basis is "area" or "group", what Alternatives was counted over.
	Basis string `json:"basis"`
}

// Neighbourhood bases.
const (
	BasisArea  = "area"
	BasisGroup = "group"
)

// Confidence evidence: staying longDwell times the dwell, or being more
// than veryWeak dB below the threshold.
const (
	longDwell = 6
	veryWeak  = 10
)

// Sticky judges whether the station in v is stuck on its AP. A weak
// station with nowhere else to go is a coverage hole, not a sticky
// client, and is reported as such through ReasonNoAlternative.
func (p Params) Sticky(ix *wireless.Index, v *wireless.ClientView) Sticky {
	return p.StickyTrack(ix, v, nil)
}

// StickyTrack is Sticky with the station's roaming history: having been
// seen with a much better signal on another AP is direct evidence that a
// better AP is within reach.
func (p Params) StickyTrack(ix *wireless.Index, v *wireless.ClientView, t *Track) Sticky {
	if v == nil || v.Client == nil {
		return Sticky{}
	}
	var s *wireless.Snapshot
	if ix != nil {
		s, _ = ix.ClientSnapshot(v.Client)
		if s == nil {
			// Callers can provide a view assembled outside the index. Only use a
			// host fallback when both controller identity and AP pointer agree.
			if candidate, ok := ix.Snapshot(v.Controller.Host); ok && candidate.Controller == v.Controller {
				for i := range candidate.AccessPoints.Facts {
					if &candidate.AccessPoints.Facts[i] == v.AP {
						s = candidate
						break
					}
				}
			}
		}
	}
	return p.sticky(s, v, t, nil)
}

// Alternatives counts running APs near the serving AP. An incomplete AP
// inventory, missing serving AP or unknown group cannot establish absence.
func (p Params) Alternatives(s *wireless.Snapshot, serving *wireless.AccessPoint) (count int, basis string, known bool) {
	if s == nil || !s.AccessPoints.Status.Complete() || serving == nil || !serving.Running() || serving.Name == "" {
		return 0, "", false
	}
	re := p.areaPattern()
	area, byArea := areaOf(re, serving.Name)
	basis = BasisGroup
	if byArea {
		basis = BasisArea
	} else if serving.Group == "" {
		return 0, "", false
	}
	complete := true
	for _, ap := range s.AccessPoints.Facts {
		if ap.Name == serving.Name || ap.State == wireless.APIdle {
			continue
		}
		if !ap.Running() || ap.Name == "" {
			complete = false
			continue
		}
		if byArea {
			a, ok := areaOf(re, ap.Name)
			if !ok {
				complete = false
			} else if a == area {
				count++
			}
		} else if ap.Group == "" {
			complete = false
		} else if ap.Group == serving.Group {
			count++
		}
	}
	return count, basis, complete || count > 0
}

func (p Params) sticky(s *wireless.Snapshot, v *wireless.ClientView, t *Track, nearby *Neighbourhood) Sticky {
	st := Sticky{Threshold: p.StickyRSSI}
	if v == nil || v.Client == nil || v.AP == nil || !v.AP.Running() || v.APConflict || v.AP.Name != v.Client.APName {
		return st
	}
	c := v.Client
	policy, ok := radioPolicy(s, v, nearby)
	if !ok {
		return st
	}
	if policy.AntiSticky && policy.AntiStickyRSSI > 0 {
		st.Threshold = policy.AntiStickyRSSI
	}
	if c.RSSI <= 0 || c.RSSI >= st.Threshold || c.Online < p.Dwell {
		return st
	}
	var known bool
	if nearby != nil {
		st.Alternatives, st.Basis, known = nearby.Alternatives(v.AP)
	} else {
		st.Alternatives, st.Basis, known = p.Alternatives(s, v.AP)
	}
	if !known {
		return st
	}
	if st.Alternatives == 0 {
		st.Reasons = []Reason{ReasonNoAlternative}
		return st
	}
	st.Suspected = true
	st.Reasons = []Reason{ReasonWeakAndStaying}
	// Confidence comes from the station's own evidence: it cannot be
	// steered, it has stayed far longer than the dwell, or it is far below
	// the threshold. Configuration gaps explain why nothing intervened and
	// are listed, but they say nothing about this station.
	evidence := 0
	if strings.EqualFold(c.Extra["BTM mode"], "Inactive") {
		st.Reasons = append(st.Reasons, ReasonNoBTM)
		evidence++
	}
	if c.Online >= longDwell*p.Dwell {
		st.Reasons = append(st.Reasons, ReasonLongDwell)
		evidence++
	}
	if c.RSSI < st.Threshold-veryWeak {
		st.Reasons = append(st.Reasons, ReasonVeryWeak)
		evidence++
	}
	if betterSeen(t, v.Client.APName, st.Threshold+veryWeak) {
		st.Reasons = append(st.Reasons, ReasonBetterAPSeen)
		evidence++
	}
	if v.Template != nil && !v.Template.BTM && s != nil && s.Configuration.Status.Complete() {
		st.Reasons = append(st.Reasons, ReasonSSIDNoBTM)
	}
	if policy.AntiStickyDisabled {
		st.Reasons = append(st.Reasons, ReasonNoAntiSticky)
	}
	st.Confidence = Confidence(min(1+evidence, int(ConfidenceHigh)))
	return st
}

// A missing declaration permits the operator threshold. Contradictory
// evidence or an unavailable serving radio cannot establish stickiness.
func radioPolicy(s *wireless.Snapshot, v *wireless.ClientView, nearby *Neighbourhood) (wireless.RadioPolicy, bool) {
	var empty wireless.RadioPolicy
	if s == nil || !s.AccessPoints.Status.Complete() {
		return empty, false
	}
	if v.Client.RadioID == 0 && len(v.AP.Radios) == 0 {
		return empty, true
	}
	r, ok := v.AP.Radio(v.Client.RadioID)
	if !ok || r.ID < 1 || !r.OperationalKnown() || !r.Up {
		return empty, false
	}
	cfg, ok := s.Config()
	if !ok || !s.Configuration.Status.Complete() {
		return empty, v.Config == nil && !ok
	}
	var index *wireless.RadioPolicies
	if nearby != nil {
		index = nearby.policies
	} else {
		index = cfg.RadioPoliciesFor(v.AP.Name)
	}
	resolved := index.Resolve(v.AP.Group, v.AP.Model, v.AP.Name, r.ID, r.ReportedBand())
	return resolved.Policy, resolved.Issue == "" || resolved.Issue == "missing_radio_policy"
}

// areaPattern compiles the configured area pattern; Validate has already
// rejected an invalid one, which compiles to nil here.
func (p Params) areaPattern() *regexp.Regexp {
	if p.AreaPattern == "" {
		return nil
	}
	re, err := regexp.Compile(p.AreaPattern)
	if err != nil {
		return nil
	}
	return re
}

// areaOf extracts the area of an AP name with the pattern.
func areaOf(re *regexp.Regexp, name string) (string, bool) {
	if re == nil {
		return "", false
	}
	m := re.FindStringSubmatch(name)
	for _, g := range m[min(1, len(m)):] {
		if g != "" {
			return g, true
		}
	}
	return "", false
}

// betterSeen reports a sighting on another AP at or above rssi.
func betterSeen(t *Track, current string, rssi int) bool {
	if t == nil {
		return false
	}
	for _, e := range t.Events {
		for _, o := range []Observation{e.From, e.To} {
			if o.AP != current && o.RSSI >= rssi {
				return true
			}
		}
	}
	return false
}
