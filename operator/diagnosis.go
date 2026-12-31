package operator

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/diagnose"
	"github.com/gatework/wireless/inspect"
)

// StationDiagnosis preserves competing associations and separates missing
// evidence from a station for which the inspector found nothing wrong.
type StationDiagnosis struct {
	Associations wireless.AssociationReport `json:"associations"`
	Reports      []diagnose.Report          `json:"reports"`
	Complete     bool                       `json:"complete"`
	// TunnelEvidence links the retained candidate to both AP and client
	// receipts. ReadAssociations still returns every physical claim.
	TunnelEvidence []string `json:"tunnel_evidence,omitempty"`
	// AssociationVerified is independent of radio, signal and policy gaps.
	AssociationVerified bool     `json:"association_verified"`
	Reasons             []string `json:"reasons"`
}

// DiagnoseStation replays exactly one collection using the default diagnostic
// models. An ambiguous IP or MAC never selects a controller by iteration order.
// Public exports lack the client evidence needed to run a diagnosis.
func DiagnoseStation(ctx context.Context, req AssociationRequest) (StationDiagnosis, error) {
	// The IP lookup, the independent MAC check and the decoded member
	// must describe one database generation, even during publication.
	var out StationDiagnosis
	err := environment.Read(ctx, req.DBPath, func(db *sql.DB) error {
		var name string
		if err := db.QueryRowContext(ctx, "SELECT environment FROM metadata").Scan(&name); err != nil {
			return fmt.Errorf("wireless diagnosis: read environment: %w", err)
		}
		var err error
		out, err = diagnoseStation(ctx, req, name)
		return err
	})
	if err != nil {
		return StationDiagnosis{}, err
	}
	return out, nil
}

func diagnoseStation(ctx context.Context, req AssociationRequest, name string) (StationDiagnosis, error) {
	a, err := ReadAssociations(ctx, req)
	if err != nil {
		return StationDiagnosis{}, err
	}
	out := StationDiagnosis{Associations: a, Reports: []diagnose.Report{}, Reasons: []string{}}
	if !a.ClientScopeComplete() {
		out.Reasons = append(out.Reasons, "incomplete_controller_scope")
	}
	candidate, reason, err := out.uniqueAssociation(ctx, req, name)
	if err != nil {
		return StationDiagnosis{}, err
	}
	if reason != "" {
		out.Reasons = append(out.Reasons, reason)
		return out, nil
	}
	station := candidate.Stations[0]
	ref := environment.CollectionRef{Module: "wireless", Environment: name, ID: a.CollectionID}
	member, err := environment.PinnedMember(ctx, req.DBPath, ref, candidate.DeviceKey)
	if err != nil {
		return StationDiagnosis{}, fmt.Errorf("wireless diagnosis: %w", err)
	}
	m := &member.Member
	if m.Receipt.Source != cache.SourceCollected || controller.ReceiptFailure(m.Receipt) != "" ||
		observations.Source(m, a.CollectionID, wireless.DimensionClients) != candidate.ObservationID {
		out.Reasons = append(out.Reasons, "unconfirmed_capture")
		return out, nil
	}
	if m.Receipt.Failure != "" || m.Receipt.CloseFailure != "" || m.Receipt.StorageFailure != "" {
		out.Reasons = append(out.Reasons, "member_incomplete")
	}
	profile, ok := controller.Lookup(m.Device.Platform)
	if !ok {
		out.Reasons = append(out.Reasons, "unsupported_controller")
		return out, nil
	}
	snap, err := profile.DecodeContext(ctx, verifiedCapture(m, profile, a.CollectionID, candidate.ObservedAt))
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
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		return StationDiagnosis{}, err
	}
	candidate.Attachment = stationAttachment(m, a.CollectionID, snap, match.Clients[0].Client)
	out.finish(snap, candidate, d.Client(ix, &match.Clients[0], nil))
	return out, nil
}

func (out *StationDiagnosis) finish(snap *wireless.Snapshot, candidate wireless.AssociationCandidate, report diagnose.Report) {
	// A single local match can still be diagnosed when a peer is missing.
	// Only a confirmed association may be joined to a switch observation.
	out.AssociationVerified = out.Associations.ClientScopeComplete() && len(snap.Clients.Issues) == 0
	if out.AssociationVerified {
		out.Associations.Candidates = []wireless.AssociationCandidate{candidate}
	}
	if gap := candidate.Stations[0].SessionGap; gap != "" {
		out.Reasons = append(out.Reasons, gap)
	}
	coverage := snap.Coverage()
	for _, dim := range wireless.Dimensions() {
		if !coverage.Status(dim).Complete() {
			out.Reasons = append(out.Reasons, "missing_"+string(dim))
		} else if _, _, issues := snap.Observed(dim); len(issues) > 0 {
			out.Reasons = append(out.Reasons, "decode_warning_"+string(dim))
		}
	}
	if report.Signal.RSSI <= 0 {
		out.Reasons = append(out.Reasons, "rssi_unknown")
	}
	switch report.Signal.ChannelUsageStatus {
	case "missing":
		out.Reasons = append(out.Reasons, "serving_radio_missing")
	case "unknown":
		out.Reasons = append(out.Reasons, "channel_usage_unknown")
	}
	out.Reports = append(out.Reports, report)
	if slices.ContainsFunc(report.Findings, func(f diagnose.Finding) bool { return f.Code == diagnose.CodeEvidencePartial }) {
		out.Reasons = append(out.Reasons, string(diagnose.CodeEvidencePartial))
	}
	out.Complete = len(out.Reasons) == 0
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
func (out *StationDiagnosis) uniqueAssociation(ctx context.Context, req AssociationRequest, name string) (wireless.AssociationCandidate, string, error) {
	a := out.Associations
	var empty wireless.AssociationCandidate
	switch {
	case len(a.Candidates) == 0:
		return empty, "no_association", nil
	case len(a.Candidates) == 2 && a.ClientScopeComplete():
		return out.pairedAssociation(ctx, req, name)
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

// Keep both location claims in the raw report. For a private diagnosis
// verify the exact same scope against the original MAC tables, including
// third-party claims that did not match the IP lookup.
func (out *StationDiagnosis) pairedAssociation(ctx context.Context, req AssociationRequest, name string) (wireless.AssociationCandidate, string, error) {
	a := out.Associations
	var empty wireless.AssociationCandidate
	x, y := a.Candidates[0], a.Candidates[1]
	if x.DeviceKey == y.DeviceKey || x.AP != y.AP || len(x.Stations) != 1 || len(y.Stations) != 1 ||
		x.Stations[0].MAC != y.Stations[0].MAC || x.Stations[0].MAC.IsZero() || !x.Stations[0].MAC.Unicast() {
		return empty, "ambiguous_association", nil
	}
	r := inspect.Reader{Path: req.DBPath, Environment: name, Authorize: req.Selector.Match}
	for _, c := range a.Controllers {
		if c.InventoryBasis != "collection" {
			return empty, "ambiguous_association", nil
		}
		r.Devices = append(r.Devices, c.Device)
	}
	mac := x.Stations[0].MAC.String()
	p, err := r.Associations(ctx, inspect.Query{CollectionID: a.CollectionID, Target: mac, Limit: 1})
	if err != nil {
		return empty, "", err
	}
	if p.Scope.Devices != len(a.Controllers) || len(p.Gaps) > 0 || p.Total != 1 || len(p.Rows) != 1 {
		return empty, "ambiguous_association", nil
	}
	row := p.Rows[0]
	if row.Object.DeviceKey == y.DeviceKey {
		x, y = y, x
	}
	if row.Object.DeviceKey != x.DeviceKey || row.Object.APKey != inspect.APKey(x.DeviceKey, x.AP) ||
		!slices.Contains(row.EvidenceRefs, x.ObservationID) || !slices.Contains(row.EvidenceRefs, y.ObservationID) {
		return empty, "ambiguous_association", nil
	}
	out.TunnelEvidence = row.EvidenceRefs
	return x, "", nil
}
