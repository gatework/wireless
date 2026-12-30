package inspect

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
)

// Associations finds all candidates for a precise station selector. An IP hit
// also implicates other simultaneous observations of the same MAC.
func (r *Reader) Associations(ctx context.Context, q Query) (Page[Client], error) {
	if err := ValidateQuery("client.associations", q); err != nil {
		return Page[Client]{}, err
	}
	return guarded(ctx, r, func(ctx context.Context) (Page[Client], error) {
		return r.associations(ctx, q)
	})
}

func (r *Reader) associations(ctx context.Context, q Query) (Page[Client], error) {
	p, err := newPage[Client](r, q)
	if err != nil {
		return p, err
	}
	target, err := ExactTarget(q.Target, false)
	if err != nil {
		return p, err
	}
	keys, err := r.members(ctx, q.CollectionID, q.DeviceKey)
	if err != nil {
		return p, err
	}
	p.Scope.Devices = len(keys)
	mac, direct := target.MAC()
	matches := make(map[wireless.MAC]bool)
	if direct {
		matches[mac] = true
	}
	// An IP on a later controller can implicate an earlier association
	// with a different IP. Keep only matching stations between reads. A
	// MAC search or a single controller never decodes the clients twice.
	var candidates associationCandidates
	var window sampleWindow
	replay := false
	dims := []evidence.Dimension{clients}
	for i, k := range keys {
		s, err := r.load(ctx, q.CollectionID, k, dims, collected)
		if err != nil {
			return Page[Client]{}, err
		}
		p.record(s, dims)
		if !s.observedClients() {
			continue
		}
		window.add(s.refs[clients].ObservedAt)
		if !direct {
			known := len(matches)
			if err := s.matchAddress(ctx, target, matches); err != nil {
				return Page[Client]{}, err
			}
			replay = replay || i > 0 && known != len(matches)
		}
		if !replay && len(matches) > 0 {
			if err := candidates.add(ctx, s, matches); err != nil {
				return Page[Client]{}, err
			}
		}
	}
	if !window.first.IsZero() && !window.aligned() {
		p.gap("observation_time_mismatch")
	}
	if replay {
		candidates, err = r.replayAssociations(ctx, q.CollectionID, keys, matches)
		if err != nil {
			return Page[Client]{}, err
		}
	}
	// Address expansion has already selected every implicated MAC.
	if err := r.pageClients(ctx, &p, &candidates, Query{}); err != nil {
		return Page[Client]{}, err
	}
	if p.Total > 1 {
		p.gap("ambiguous_association")
	}
	p.Unique = new(p.Total == 1 && len(p.Gaps) == 0)
	return p, ctx.Err()
}

// Later claims can change both the total and the order before the page
// offset. Rebuild the candidates once, retaining the original coverage records.
func (r *Reader) replayAssociations(ctx context.Context, id string, keys []string, matches map[wireless.MAC]bool) (associationCandidates, error) {
	var candidates associationCandidates
	for _, key := range keys {
		s, err := r.load(ctx, id, key, []evidence.Dimension{clients}, collected)
		if err != nil {
			return associationCandidates{}, err
		}
		if err := candidates.add(ctx, s, matches); err != nil {
			return associationCandidates{}, err
		}
	}
	return candidates, nil
}

func (s *sweep) matchAddress(ctx context.Context, target wireless.Query, matches map[wireless.MAC]bool) error {
	for i := range s.snapshot.Clients.Facts {
		if err := ctx.Err(); err != nil {
			return err
		}
		c := &s.snapshot.Clients.Facts[i]
		if !c.MAC.IsZero() && target.MatchClient(*c) {
			matches[c.MAC] = true
		}
	}
	return nil
}

// Diagnose refuses to select one of multiple associations, even when pagination
// would otherwise hide a competing observation. Only the winning controller
// needs the remaining diagnostic tables.
func (r *Reader) Diagnose(ctx context.Context, q Query) (Page[Diagnosis], error) {
	if err := ValidateQuery("client.diagnose", q); err != nil {
		return Page[Diagnosis]{}, err
	}
	return guarded(ctx, r, func(ctx context.Context) (Page[Diagnosis], error) {
		return r.diagnose(ctx, q)
	})
}

func (r *Reader) diagnose(ctx context.Context, q Query) (Page[Diagnosis], error) {
	a, err := r.Associations(ctx, q)
	if err != nil {
		return Page[Diagnosis]{}, err
	}
	p := Page[Diagnosis]{Scope: a.Scope, Offset: a.Offset, Limit: a.Limit, Total: a.Total, NextOffset: a.NextOffset,
		Observations: a.Observations, Rows: []Diagnosis{}, Gaps: []string{}}
	for _, gap := range a.Gaps {
		p.gap(gap)
	}
	for _, c := range a.Rows {
		p.Rows = append(p.Rows, Diagnosis{
			Association: c, Findings: []Symptom{}, EvidenceRefs: slices.Clone(c.EvidenceRefs),
			SessionStatus: string(wireless.SessionUnverified), MissingEvidence: slices.Clone(a.Gaps),
		})
	}
	if a.Total == 0 {
		p.gap("station_unobserved")
	}
	if a.Total != 1 || len(p.Rows) != 1 || len(a.Gaps) > 0 {
		return p, ctx.Err()
	}
	row := &p.Rows[0]
	obj := row.Association.Object
	dims := wireless.Dimensions()
	s, err := r.load(ctx, q.CollectionID, obj.DeviceKey, dims, corroborate)
	if err != nil {
		return Page[Diagnosis]{}, err
	}
	if !s.verified(clients) || len(row.EvidenceRefs) == 0 || row.EvidenceRefs[0] != s.refs[clients].ID {
		p.gap("association_unconfirmed")
		row.MissingEvidence = slices.Clone(p.Gaps)
		return p, ctx.Err()
	}
	for _, d := range dims {
		if !slices.Contains(row.EvidenceRefs, s.refs[d].ID) {
			p.Observations = append(p.Observations, s.refs[d])
		}
	}
	for _, gap := range s.gaps {
		p.gap(gap)
	}
	// A decoder may have emitted partial positive facts. Exclude the whole
	// table from inference when its receipt or join keys are incomplete.
	s.discardIncomplete()
	ix := wireless.NewIndex(s.snapshot)
	query, err := ExactTarget(obj.MAC, true)
	if err != nil {
		return Page[Diagnosis]{}, err
	}
	views := ix.Find(query).Clients
	if len(views) != 1 || views[0].APConflict || APKey(s.key, views[0].Client.APName) != obj.APKey {
		p.gap("ambiguous_association")
		row.MissingEvidence = slices.Clone(p.Gaps)
		return p, ctx.Err()
	}
	d, err := diagnose.New(r.Models)
	if err != nil {
		return Page[Diagnosis]{}, err
	}
	model, err := json.Marshal(r.Models)
	if err != nil {
		return Page[Diagnosis]{}, err
	}
	row.ModelID = string(evidence.DigestOf(model))
	row.Unique = true
	s.diagnoseStation(&p, row, d, ix, &views[0])
	return p, ctx.Err()
}

func (s *sweep) diagnoseStation(p *Page[Diagnosis], row *Diagnosis, d *diagnose.Diagnoser, ix *wireless.Index, v *wireless.ClientView) {

	_, status := v.Authorization()
	if _, required := v.Access.Authenticator(); !required && (status == wireless.SessionAbsent || v.Access == wireless.AccessUnknown) {
		// A missing authenticator is not a failed authorization. Do not use
		// an unclassified session for VLAN findings either.
		status, v.SessionStatus = wireless.SessionUnverified, wireless.SessionUnverified
	}
	row.SessionStatus = string(status)
	switch {
	case status == wireless.SessionConflict:
		p.gap("association_conflict")
	case status == wireless.SessionAmbiguous:
		p.gap("ambiguous_session")
	case v.Access == wireless.AccessUnknown:
		p.gap("authenticator_unknown")
	}
	if v.AdmissionGap != "" {
		p.gap("admission_unverified_" + string(v.AdmissionGap))
	}
	report := d.Client(ix, v, nil)
	for _, f := range report.Findings {
		symptom := s.symptom(v, &report, f)
		for _, gap := range symptom.MissingEvidence {
			p.gap(gap)
		}
		row.Findings = append(row.Findings, symptom)
		for _, id := range symptom.EvidenceRefs {
			if !slices.Contains(row.EvidenceRefs, id) {
				row.EvidenceRefs = append(row.EvidenceRefs, id)
			}
		}
	}
	row.MissingEvidence = slices.Clone(p.Gaps)
}

// A reason must come from a diagnostic code or the quality model, never
// from a device message. An empty cause leaves a plain observation.
var symptomCauses = map[diagnose.Code]string{
	diagnose.CodeNoSession:    "authentication_session_missing",
	diagnose.CodeVLANMismatch: "authorization_vlan_mismatch",
	diagnose.CodeVLANOverride: "authorization_vlan_override",
	diagnose.CodeNoIPv4:       "address_assignment_failure",
	diagnose.CodeLinkLocal:    "address_assignment_failure",
	diagnose.CodeDuplicateIP:  "address_conflict",
	diagnose.CodeConflicts:    "address_conflict",
	diagnose.CodeBlocked:      "access_blocked",
	diagnose.CodeSticky:       "sticky_client",
	diagnose.CodeCoverageGap:  "coverage_gap",
	diagnose.CodeEchoLoss:     "control_link_loss",
	diagnose.CodeAPRebooted:   "recent_ap_restart",
	diagnose.CodePolicy:       "roaming_policy",
}

func (s *sweep) symptom(v *wireless.ClientView, report *diagnose.Report, f diagnose.Finding) Symptom {
	out := Symptom{Layer: string(f.Layer), Level: f.Level.String(), Code: string(f.Code), Basis: "inferred",
		PossibleCause: symptomCauses[f.Code], EvidenceRefs: s.ids(clients), MissingEvidence: []string{},
		SuggestedOperation: "wireless.client.associations"}
	switch f.Code {
	case diagnose.CodeAccess, diagnose.CodeNoSession, diagnose.CodeVLANOverride, diagnose.CodeVLANMismatch,
		diagnose.CodeUnverifiedSession, diagnose.CodeAmbiguousSession, diagnose.CodeLegacySecurity,
		diagnose.CodeSharedKey, diagnose.CodeRandomizedMACAuth:
		s.authEvidence(v, f.Code, &out)
	case diagnose.CodeSignal, diagnose.CodeQuality, diagnose.CodeBand24, diagnose.CodeSticky, diagnose.CodeCoverageGap:
		out.SuggestedOperation = "wireless.radio.list"
		s.supports(&out, aps)
		if f.Code == diagnose.CodeQuality {
			out.PossibleCause = string(report.Quality.Cause)
			if s.verified(aps) && v.Radio == nil {
				out.MissingEvidence = append(out.MissingEvidence, "radio_unavailable")
			}
		}
	case diagnose.CodeAPRebooted, diagnose.CodeAPUnknown, diagnose.CodeEchoLoss, diagnose.CodePolicy:
		out.SuggestedOperation = "wireless.controller.get"
		if v.Client.APName != "" {
			out.SuggestedOperation = "wireless.ap.get"
		}
		s.supports(&out, aps)
		if f.Code == diagnose.CodePolicy {
			s.supports(&out, wireless.DimensionConfiguration)
		}
	case diagnose.CodeSignalUnknown:
		out.MissingEvidence = append(out.MissingEvidence, "signal_unavailable")
	case diagnose.CodeIPv4Unknown:
		out.MissingEvidence = append(out.MissingEvidence, "ipv4_unavailable")
	case diagnose.CodeBlocked:
		out.SuggestedOperation = "wireless.risk.list"
		s.supports(&out, wireless.DimensionBlocked)
	case diagnose.CodeConflicts:
		out.SuggestedOperation = "wireless.risk.list"
		s.supports(&out, wireless.DimensionConflicts)
	case diagnose.CodeRoam, diagnose.CodeRandomizedMAC, diagnose.CodeLegacyPHY,
		diagnose.CodeNoIPv4, diagnose.CodeLinkLocal, diagnose.CodeDuplicateIP:
		// These observations are fully described by the station table.
	case diagnose.CodeEvidencePartial:
		out.SuggestedOperation = "wireless.controller.get"
		switch f.Dimension {
		case aps:
			out.SuggestedOperation = "wireless.ap.check"
		case configDim:
			out.SuggestedOperation = "wireless.config.services"
		case wireless.DimensionBSS:
			out.SuggestedOperation = "wireless.bss.list"
		case wireless.DimensionDot1X, wireless.DimensionMAC:
			out.SuggestedOperation = "wireless.auth.sessions"
		}
		if f.Dimension != "" && f.Dimension == v.AdmissionGap {
			out.MissingEvidence = append(out.MissingEvidence, "admission_unverified_"+string(f.Dimension))
		} else if f.Dimension != "" {
			out.MissingEvidence = append(out.MissingEvidence, "incomplete_"+string(f.Dimension))
		} else {
			out.MissingEvidence = append(out.MissingEvidence, "additional_evidence_unavailable")
		}
		if f.Dimension != clients && s.verified(f.Dimension) {
			out.EvidenceRefs = append(out.EvidenceRefs, s.refs[f.Dimension].ID)
		}
	case diagnose.CodeElsewhere, diagnose.CodePingPong, diagnose.CodeRoamHistory,
		diagnose.CodeTrackSparse:
		// No cross-controller inference or history is requested in this view.
		out.MissingEvidence = append(out.MissingEvidence, "additional_evidence_unavailable")
	}
	return out
}

func (s *sweep) authEvidence(v *wireless.ClientView, code diagnose.Code, out *Symptom) {
	out.SuggestedOperation = "wireless.auth.sessions"
	if v.Template != nil {
		s.supports(out, wireless.DimensionConfiguration)
		if s.verified(wireless.DimensionBSS) {
			s.supports(out, wireless.DimensionBSS)
		}
	}
	if code == diagnose.CodeLegacySecurity || code == diagnose.CodeSharedKey || code == diagnose.CodeRandomizedMACAuth {
		return
	}
	if kind, required := v.Access.Authenticator(); required {
		dim := wireless.DimensionDot1X
		if kind == wireless.AuthMAC {
			dim = wireless.DimensionMAC
		}
		s.supports(out, dim)
	}
	switch {
	case v.SessionStatus == wireless.SessionConflict:
		out.MissingEvidence = append(out.MissingEvidence, "association_conflict")
	case v.SessionStatus == wireless.SessionAmbiguous:
		out.MissingEvidence = append(out.MissingEvidence, "ambiguous_session")
	case v.Access == wireless.AccessUnknown:
		out.MissingEvidence = append(out.MissingEvidence, "authenticator_unknown")
	}
}

func (s *sweep) supports(out *Symptom, dim evidence.Dimension) {
	ref := s.refs[dim]
	if s.verified(dim) {
		out.EvidenceRefs = append(out.EvidenceRefs, ref.ID)
		return
	}
	out.MissingEvidence = append(out.MissingEvidence, "incomplete_"+string(dim))
	if !ref.ObservedAt.IsZero() && !wireless.SessionTimeVerified(s.refs[clients].ObservedAt, ref.ObservedAt) {
		out.MissingEvidence = append(out.MissingEvidence, "observation_time_mismatch")
	}
}

func (s *sweep) discardIncomplete() {
	v := s.snapshot
	if !s.verified(clients) {
		v.Clients = evidence.NotRequested[wireless.Client](clients)
	}
	if !s.verified(aps) {
		v.AccessPoints = evidence.NotRequested[wireless.AccessPoint](aps)
		v.Capacity = wireless.APCapacity{}
	}
	if !s.verified(wireless.DimensionConfiguration) {
		v.Configuration = evidence.NotRequested[wireless.Configuration](wireless.DimensionConfiguration)
	}
	if !s.verified(wireless.DimensionBSS) {
		// A failed BSSID lookup cannot be retried as a name-only SSID join.
		v.BSS = evidence.Observation[wireless.BSS]{Dimension: wireless.DimensionBSS, Status: s.refs[wireless.DimensionBSS].Status}
	}
	if !s.verified(wireless.DimensionMAC) {
		v.MAC = evidence.NotRequested[wireless.AuthSession](wireless.DimensionMAC)
	}
	if !s.verified(wireless.DimensionDot1X) {
		v.Dot1X = evidence.NotRequested[wireless.AuthSession](wireless.DimensionDot1X)
	}
	if !s.verified(wireless.DimensionBlocked) {
		v.Blocked = evidence.NotRequested[wireless.BlockedMAC](wireless.DimensionBlocked)
	}
	if !s.verified(wireless.DimensionConflicts) {
		v.Conflicts = evidence.NotRequested[wireless.IPConflict](wireless.DimensionConflicts)
	}
}
