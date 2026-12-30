package diagnose

import (
	"cmp"
	"slices"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
)

// Symptom selects which findings an operator should examine first.
// It never changes the evidence, grades or severity of the report.
type Symptom string

// Symptoms supported by the single-station panel.
const (
	SymptomAuto       Symptom = "auto"
	SymptomSlow       Symptom = "slow"
	SymptomConnect    Symptom = "connect"
	SymptomDisconnect Symptom = "disconnect"
	SymptomRoam       Symptom = "roam"
	SymptomAddress    Symptom = "address"
)

var priorities = map[Symptom][]Code{
	SymptomAuto:       {CodeBlocked, CodeNoSession, CodeVLANMismatch, CodeNoIPv4, CodeLinkLocal, CodePingPong, CodeEchoLoss, CodeQuality, CodeSticky},
	SymptomSlow:       {CodeQuality, CodeSignalUnknown, CodeLegacyPHY, CodeSticky, CodeCoverageGap, CodeEchoLoss},
	SymptomConnect:    {CodeBlocked, CodeNoSession, CodeVLANMismatch, CodeNoIPv4, CodeLinkLocal, CodeAmbiguousSession, CodeUnverifiedSession, CodeRandomizedMACAuth},
	SymptomDisconnect: {CodeEchoLoss, CodeAPRebooted, CodePingPong, CodeElsewhere, CodeCoverageGap, CodeSticky, CodeQuality, CodeTrackSparse},
	SymptomRoam:       {CodePingPong, CodeSticky, CodeCoverageGap, CodeElsewhere, CodeTrackSparse, CodePolicy},
	SymptomAddress:    {CodeNoIPv4, CodeLinkLocal, CodeVLANMismatch, CodeDuplicateIP, CodeConflicts, CodeIPv4Unknown},
}

func (s Symptom) String() string { return string(s) }

// Valid reports whether s is a supported prioritization.
func (s Symptom) Valid() bool {
	_, ok := priorities[s]
	return ok
}

// Relevant reports whether the finding can support a lead for this
// symptom. A normal result or routine association detail cannot do so.
func (s Symptom) Relevant(f Finding) bool {
	if s == SymptomAuto {
		return f.Level >= LevelWarn
	}
	if f.Level == LevelOK || f.Code == CodeQuality && f.Level < LevelWarn {
		return false
	}
	return slices.Contains(priorities[s], f.Code)
}

// Prioritize returns a stable copy. An explicit symptom highlights relevant
// evidence first. Automatic triage starts with severity. Keep the original
// layer order for ties, including multiple incomplete dimensions.
func (s Symptom) Prioritize(findings []Finding) []Finding {
	out := slices.Clone(findings)
	order := priorities[s]
	rank := func(f Finding) int {
		if f.Level == LevelOK || f.Code == CodeQuality && f.Level < LevelWarn {
			return len(order)
		}
		if i := slices.Index(order, f.Code); i >= 0 {
			return i
		}
		return len(order)
	}
	slices.SortStableFunc(out, func(a, b Finding) int {
		level := cmp.Compare(b.Level, a.Level)
		relevance := cmp.Compare(rank(a), rank(b))
		if s == SymptomAuto {
			return cmp.Or(level, relevance)
		}
		return cmp.Or(relevance, level)
	})
	return out
}

// RadioComparison describes one controller's serving radio. Clients includes
// the subject. Scored, Weak and MeanQuality cover only the other stations
// with measurable signal. A zero denominator supplies no comparison.
type RadioComparison struct {
	Clients, Scored, Weak int
	WeakBelow             int
	MeanQuality           float64
	Usage                 int
	UsageKnown, Busy      bool
}

// CompareRadio compares physical peers on the exact serving radio. A targeted
// reply needs the separate peer listing. Never join by AP name across hosts.
func (d *Diagnoser) CompareRadio(ix *wireless.Index, v *wireless.ClientView) (RadioComparison, bool) {
	s, ok := ix.ClientSnapshot(v.Client)
	if !ok || !comparableRadio(s, v) {
		return RadioComparison{}, false
	}
	r := RadioComparison{WeakBelow: d.roaming.StickyRSSI, UsageKnown: v.Radio.Measured()}
	if r.UsageKnown {
		r.Usage = v.Radio.Usage
		r.Busy = d.quality.Airtime.Score(float64(r.Usage)) < d.quality.Poor
	}
	seen := make(map[wireless.MAC]bool, min(v.RadioLoad.Clients, len(s.Clients.Facts)))
	for peer := range ix.AssociationsOn(s.Controller.Host) {
		if peer.AP != v.AP || peer.Radio != v.Radio {
			continue
		}
		c := peer.Client
		if c.MAC.IsZero() || !c.MAC.Unicast() || seen[c.MAC] {
			return RadioComparison{}, false
		}
		seen[c.MAC] = true
		r.Clients++
		if c == v.Client || c.RSSI <= 0 {
			continue
		}
		score, grade := d.quality.Rating(quality.InputOf(&peer))
		if grade != quality.GradeUnknown {
			r.Scored++
			r.MeanQuality += float64(score)
			if c.RSSI < r.WeakBelow {
				r.Weak++
			}
		}
	}
	if r.Scored > 0 {
		r.MeanQuality /= float64(r.Scored)
	}
	if r.Clients != v.RadioLoad.Clients || !seen[v.Client.MAC] {
		return RadioComparison{}, false
	}
	return r, true
}

// A point query can prove the association independently of an incomplete
// follow-up. An uncertain denominator cannot prove that other users are fine.
func comparableRadio(s *wireless.Snapshot, v *wireless.ClientView) bool {
	if !s.Clients.Status.Complete() || !s.AccessPoints.Status.Complete() || len(s.Clients.Issues) != 0 || len(s.AccessPoints.Issues) != 0 {
		return false
	}
	if v.APConflict || v.AP == nil || !v.AP.Running() || v.Radio == nil || !v.Radio.Up || !v.Radio.OperationalKnown() ||
		v.RadioLoad.Clients < 1 || v.Client.RadioID <= 0 || !wireless.SessionTimeVerified(s.Clients.ObservedAt, s.AccessPoints.ObservedAt) {
		return false
	}
	scope := s.Station
	return scope == nil || scope.MAC == v.Client.MAC && scope.Association.Complete() && scope.Peers.Complete() &&
		wireless.SessionTimeVerified(scope.ObservedAt, s.Clients.ObservedAt) && wireless.SessionTimeVerified(scope.ObservedAt, s.AccessPoints.ObservedAt)
}
