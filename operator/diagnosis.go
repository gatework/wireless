package operator

import (
	"context"
	"fmt"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/diagnose"
)

// StationDiagnosis preserves competing associations and separates missing
// evidence from a station for which the inspector found nothing wrong.
type StationDiagnosis struct {
	Associations wireless.AssociationReport `json:"associations"`
	Reports      []diagnose.Report          `json:"reports"`
	Complete     bool                       `json:"complete"`
	Reasons      []string                   `json:"reasons"`
}

// DiagnoseStation replays exactly one collection using the default diagnostic
// models. An ambiguous IP or MAC never selects a controller by iteration order.
// Public exports lack the client evidence needed to run a diagnosis.
func DiagnoseStation(ctx context.Context, req AssociationRequest) (StationDiagnosis, error) {
	a, err := ReadAssociations(ctx, req)
	if err != nil {
		return StationDiagnosis{}, err
	}
	out := StationDiagnosis{Associations: a, Reports: []diagnose.Report{}, Reasons: []string{}}
	candidate, reason, err := uniqueAssociation(ctx, req, a)
	if err != nil {
		return StationDiagnosis{}, err
	}
	if reason != "" {
		out.Reasons = append(out.Reasons, reason)
		return out, nil
	}
	station := candidate.Stations[0]
	m, err := environment.LoadMember(ctx, req.DBPath, a.CollectionID, candidate.DeviceKey)
	if err != nil {
		return StationDiagnosis{}, fmt.Errorf("wireless diagnosis: %w", err)
	}
	if m.Receipt.Source != cache.SourceCollected || m.Receipt.Failure != "" ||
		observations.Source(&m, a.CollectionID, wireless.DimensionClients) != candidate.ObservationID {
		out.Reasons = append(out.Reasons, "unconfirmed_capture")
		return out, nil
	}
	profile, ok := controller.Lookup(m.Device.Platform)
	if !ok {
		out.Reasons = append(out.Reasons, "unsupported_controller")
		return out, nil
	}
	snap, err := profile.DecodeContext(ctx, verifiedCapture(&m, profile, a.CollectionID, candidate.ObservedAt))
	if err != nil {
		return StationDiagnosis{}, err
	}
	if !snap.Clients.Status.Complete() || !snap.Clients.ObservedAt.Equal(candidate.ObservedAt) ||
		m.SourceObservation(a.CollectionID, snap.Clients.Sources) != candidate.ObservationID {
		out.Reasons = append(out.Reasons, "incomplete_station_evidence")
		return out, nil
	}
	ix := wireless.NewIndex(snap)
	q, err := wireless.ParseQuery(station.MAC.String())
	if err != nil {
		return StationDiagnosis{}, err
	}
	match := ix.Find(q)
	if len(match.Clients) != 1 || match.Clients[0].Client.APName != candidate.AP {
		out.Reasons = append(out.Reasons, "ambiguous_association")
		return out, nil
	}
	if station.SessionGap != "" {
		out.Reasons = append(out.Reasons, station.SessionGap)
	}
	coverage := snap.Coverage()
	for _, dim := range wireless.Dimensions() {
		if !coverage.Status(dim).Complete() {
			out.Reasons = append(out.Reasons, "missing_"+string(dim))
		}
	}
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		return StationDiagnosis{}, err
	}
	out.Reports = append(out.Reports, d.Client(ix, &match.Clients[0], nil))
	out.Complete = len(out.Reasons) == 0
	return out, nil
}

// Only fresh, command-bound observations may influence a diagnosis. In
// particular, a stale configuration must not change the inferred authenticator.
func verifiedCapture(m *environment.Member, profile controller.Profile, id string, at time.Time) capture.Capture {
	c := capture.Capture{Host: m.Capture.Host, DeviceKey: m.Capture.DeviceKey, Prompt: m.Capture.Prompt}
	for _, dim := range wireless.Dimensions() {
		cmds := profile.CollectCommands(dim)
		if len(cmds) != 1 {
			continue
		}
		ref := observations.Source(m, id, dim)
		if ref == "" {
			continue
		}
		for i, o := range m.Capture.Outputs {
			if o.Command == cmds[0] && ref == environment.ObservationID(id, m.Receipt.DeviceKey(), i) && at.Sub(o.RecordedAt).Abs() <= 30*time.Minute {
				c.Outputs = append(c.Outputs, o)
			}
		}
	}
	return c
}

// An IP can be unique while its MAC has simultaneous associations elsewhere.
// Keep the original selector and collection when checking the second identity.
func uniqueAssociation(ctx context.Context, req AssociationRequest, a wireless.AssociationReport) (wireless.AssociationCandidate, string, error) {
	var empty wireless.AssociationCandidate
	for _, c := range a.Controllers {
		if !c.Status.Complete() || c.Failure != "" {
			return empty, "incomplete_controller_scope", nil
		}
	}
	switch {
	case len(a.Candidates) == 0:
		return empty, "no_association", nil
	case len(a.Candidates) > 1 || len(a.Candidates[0].Stations) > 1:
		return empty, "ambiguous_association", nil
	case len(a.Candidates[0].Stations) == 0:
		return empty, "missing_station_evidence", nil
	}
	c := a.Candidates[0]
	mac := c.Stations[0].MAC
	if mac.IsZero() || !mac.Unicast() || c.ObservedAt.IsZero() || c.ObservationID == "" {
		return empty, "invalid_station_identity", nil
	}
	if a.Subject == mac.String() {
		return c, "", nil
	}
	req.Subject = mac.String()
	byMAC, err := ReadAssociations(ctx, req)
	if err != nil {
		return empty, "", err
	}
	if len(byMAC.Candidates) != 1 || byMAC.Candidates[0].ObservationID != c.ObservationID || byMAC.Candidates[0].AP != c.AP || len(byMAC.Candidates[0].Stations) != 1 {
		return empty, "ambiguous_association", nil
	}
	return c, "", nil
}
