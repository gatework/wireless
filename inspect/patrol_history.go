package inspect

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

const (
	patrolAPDay  = 24 * time.Hour
	patrolAPWeek = 7 * patrolAPDay
)

// History is an explanation of a current observation, never an assessment
// baseline. It must not affect the finding, its impact or its comparison.
func (r *Reader) classifyPatrolAPs(ctx context.Context, p *patrol.Report, runs []environment.BatchSummary, now time.Time) error {
	pending := make(map[string]patrolAPs)
	for i := range p.Items {
		item := &p.Items[i]
		if item.Rule != string(health.RuleAPNotRunning) || item.Status != "fail" {
			continue
		}
		item.Assessment = &patrol.History{Kind: ConfirmationNeedsVerification}
		if item.HistoryDeviceKey == "" || item.HistoryObjectKey == "" || len(item.Evidence) == 0 {
			continue
		}
		if pending[item.HistoryDeviceKey] == nil {
			pending[item.HistoryDeviceKey] = make(patrolAPs)
		}
		pending[item.HistoryDeviceKey][item.HistoryObjectKey] = &patrolAP{item: item}
	}
	// A pinned replay has no run list. A scheduled result may be older
	// than the latest visible publication, which cannot support it.
	runs = runs[:min(32, len(runs))]
	start := slices.IndexFunc(runs, func(b environment.BatchSummary) bool { return b.ID == p.After })
	if len(pending) == 0 || start < 0 {
		return ctx.Err()
	}
	var scope []string
	for i, run := range runs[start:] {
		keys, err := r.members(ctx, run.ID, "")
		if err == nil && (len(keys) != run.Members || i > 0 && !slices.Equal(scope, keys)) {
			break
		}
		if err == nil {
			scope = keys
			err = r.patrolAPBatch(ctx, run.ID, keys, pending, now, i == 0)
		}
		// Do not lose a verified current finding to a missing old capture.
		if errors.Is(err, environment.ErrReplayUnavailable) || errors.Is(err, environment.ErrUnattestedCommand) {
			break
		}
		if err != nil {
			return err
		}
		if len(pending) == 0 {
			break
		}
	}
	return ctx.Err()
}

// The evaluated batch needs the entire visible AP inventory to distinguish
// a verified shared registration from competing claims. For older batches
// decode only controllers with open histories, once per controller.
func (r *Reader) patrolAPBatch(ctx context.Context, id string, keys []string, pending map[string]patrolAPs, now time.Time, anchor bool) error {
	var sweeps []*sweep
	for _, key := range keys {
		if !anchor && len(pending[key]) == 0 {
			continue
		}
		s, err := r.load(ctx, id, key, []evidence.Dimension{aps}, collected)
		if err != nil {
			return err
		}
		at := s.refs[aps].ObservedAt
		if !s.verified(aps) || len(s.gaps) != 0 || at.IsZero() || at.After(now) {
			if anchor {
				return environment.ErrReplayUnavailable
			}
			delete(pending, key)
			continue
		}
		s.retainAPIdentity()
		sweeps = append(sweeps, s)
	}
	var shared map[*wireless.AccessPoint]bool
	if anchor && len(sweeps) > 1 {
		shared = patrolAPRegistrations(sweeps)
	}
	for _, s := range sweeps {
		if tracks := pending[s.key]; len(tracks) != 0 {
			tracks.observe(s, shared)
			if len(tracks) == 0 {
				delete(pending, s.key)
			}
		}
	}
	return ctx.Err()
}

// True means an attested pair. False means other controllers claimed the
// same hardware without establishing that relationship. Neither can be
// interpreted as an independent transition of this physical AP.
func patrolAPRegistrations(sweeps []*sweep) map[*wireless.AccessPoint]bool {
	snaps := make([]*wireless.Snapshot, 0, len(sweeps))
	macs := make(map[wireless.MAC]int)
	serials := make(map[string]int)
	for _, s := range sweeps {
		snaps = append(snaps, s.snapshot)
		for i := range s.snapshot.AccessPoints.Facts {
			ap := &s.snapshot.AccessPoints.Facts[i]
			if serial := ap.HardwareSerial(); serial != "" {
				serials[serial]++
			}
			if !ap.MAC.IsZero() {
				macs[ap.MAC]++
			}
		}
	}
	view := wireless.ReconcileTunnels(snaps)
	shared := make(map[*wireless.AccessPoint]bool)
	for _, snap := range snaps {
		for i := range snap.AccessPoints.Facts {
			ap := &snap.AccessPoints.Facts[i]
			if ap.State != wireless.APIdle {
				continue
			}
			if primary := view.APPrimary(ap); primary != nil {
				shared[ap], shared[primary] = true, true
			} else if !shared[ap] && (serials[ap.HardwareSerial()] > 1 || macs[ap.MAC] > 1) {
				shared[ap] = false
			}
		}
	}
	return shared
}

type patrolAPs map[string]*patrolAP

type patrolAP struct {
	item  *patrol.Item
	state wireless.APState
	last  hardware
	known hardware
}

func (tracks patrolAPs) observe(s *sweep, shared map[*wireless.AccessPoint]bool) {
	rows := s.snapshot.AccessPoints.Facts
	e := evaluation{hardware: make(map[string]hardware, len(rows)), names: make(map[string]string, len(rows))}
	e.recordHardware(s.key, rows)
	// Use the names already indexed by recordHardware. Avoid hashing every
	// AP twice or rescanning the inventory for every individual finding.
	byName := make(map[string]*patrolAP, len(tracks))
	for key, t := range tracks {
		if name := e.names[key]; name != "" {
			byName[name] = t
		}
	}
	clear(tracks) // Only continuous, still open histories survive this batch.
	var known, current *hardwareClaims
	for i := range rows {
		ap := &rows[i]
		t := byName[ap.Name]
		if t == nil {
			continue
		}
		key := t.item.HistoryObjectKey
		isPair, contested := shared[ap]
		if contested && !isPair || !t.observe(s.refs[aps], e.hardware[key], ap.State) {
			continue
		}
		if isPair {
			t.item.Assessment.Kind = "shared_registration"
			continue
		}
		if t.known.mac.IsZero() || t.known.serial == "" {
			known, current = t.known.inventory, e.hardware[key].inventory
		}
		tracks[key] = t
	}
	// An identifier supplied later must not have belonged to another AP
	// in ANY intervening inventory. All tracks share one controller's claims.
	// Merge once, after checking every track, to exclude the row itself.
	if known != current {
		maps.Copy(known.serials, current.serials)
		maps.Copy(known.macs, current.macs)
	}
}

// Walk backwards through independent AP table times. The first sample just
// beyond seven days is usable only as the left boundary of an all-Idle span.
func (t *patrolAP) observe(ref ObservationRef, id hardware, state wireless.APState) bool {
	h, at := t.item.Assessment, ref.ObservedAt
	if !state.Known() || id.ambiguous || id.mac.IsZero() && id.serial == "" {
		return false
	}
	if h.Samples == 0 {
		if state != wireless.APIdle || !slices.Contains(t.item.Evidence, ref.ID) {
			return false
		}
		h.Last, t.known = at, id
	} else if !at.Before(h.First) || t.last.discontinuity(id) != "" || t.known.discontinuity(id) != "" {
		return false
	}
	span := h.Last.Sub(at)
	if h.Changes > 0 && span > patrolAPDay {
		return false
	}
	if span > patrolAPWeek && (state != wireless.APIdle || h.Samples < 2) {
		return false
	}
	if h.Samples > 0 && t.state != state {
		h.Changes++
	}
	h.Samples++
	h.First = at
	t.state, t.last = state, id
	// A temporarily absent MAC, serial or model cannot mask replacement.
	if t.known.mac.IsZero() {
		t.known.mac = id.mac
	}
	if t.known.serial == "" {
		t.known.serial = id.serial
	}
	if t.known.model == "" {
		t.known.model = id.model
	}
	switch {
	case h.Changes >= 2 && span <= patrolAPDay:
		h.Kind = "flapping"
	case h.Samples == 2 && state == wireless.APRun:
		h.Kind = "suspected_offline"
	case h.Samples >= 3 && h.Changes == 0 && span >= patrolAPWeek:
		h.Kind = "long_idle"
	}
	return span < patrolAPWeek && (h.Changes == 0 || span < patrolAPDay)
}
