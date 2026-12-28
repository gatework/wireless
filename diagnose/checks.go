package diagnose

import (
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
)

func checkAssociation(_ *Diagnoser, s *subject) []Finding {
	v := s.view
	var out []Finding
	if v.Client.Roam != "" {
		out = append(out, newFinding(LayerAssociation, LevelInfo, CodeRoam, v.Client.Roam))
	}
	if len(v.Elsewhere) > 0 {
		labels := make([]string, 0, len(v.Elsewhere))
		for _, c := range v.Elsewhere {
			other, _ := s.index.Snapshot(c.Host)
			if c.Host != v.Controller.Host && s.comparableClients(other) {
				labels = append(labels, c.Label())
			}
		}
		if len(labels) != len(v.Elsewhere) {
			s.missing(wireless.DimensionClients)
		}
		if len(labels) > 0 {
			out = append(out, newFinding(LayerAssociation, LevelWarn, CodeElsewhere, strings.Join(labels, ", ")))
		}
	}
	if v.Client.MAC.LocallyAdministered() {
		switch v.Access {
		case wireless.AccessPSKMAC, wireless.AccessMAC, wireless.AccessMACPortal, wireless.AccessPSKMACPortal:
			out = append(out, newFinding(LayerAssociation, LevelWarn, CodeRandomizedMACAuth))
		case wireless.AccessUnknown, wireless.AccessDot1X, wireless.AccessPSK, wireless.AccessPortal, wireless.AccessOpen:
			out = append(out, newFinding(LayerAssociation, LevelInfo, CodeRandomizedMAC))
		}
	}
	return out
}

// checkQuality reports the scored link quality and its main cause, then
// the signal detail an operator compares against the AP's coverage.
func checkQuality(d *Diagnoser, s *subject) []Finding {
	v, q := s.view, s.quality
	if q.Grade == quality.GradeUnknown {
		return []Finding{newFinding(LayerRadio, LevelInfo, CodeSignalUnknown, v.Client.RSSI)}
	}
	level := map[quality.Grade]Level{
		quality.GradeExcellent: LevelOK, quality.GradeGood: LevelInfo, quality.GradeFair: LevelWarn, quality.GradePoor: LevelFail,
	}[q.Grade]
	out := []Finding{newFinding(LayerRadio, level, CodeQuality, q.Grade.Word(), q.Total, causeText(q.Cause))}
	if dbm, ok := v.SignalDBm(); ok {
		out = append(out, newFinding(LayerRadio, LevelOK, CodeSignal, v.Client.RSSI, dbm))
	}
	return out
}

func checkPHY(_ *Diagnoser, s *subject) []Finding {
	v := s.view
	var out []Finding
	switch strings.ToLower(v.Client.Mode) {
	case "802.11b", "802.11g", "802.11a":
		out = append(out, newFinding(LayerRadio, LevelWarn, CodeLegacyPHY, v.Client.Mode))
	}
	if v.Band() == wireless.Band2G4 && v.AP != nil && slices.ContainsFunc(v.AP.Radios, func(r wireless.Radio) bool {
		return r.Up && r.OperationalKnown() && r.Band() == wireless.Band5G
	}) {
		out = append(out, newFinding(LayerRadio, LevelInfo, CodeBand24))
	}
	return out
}

func checkAccess(_ *Diagnoser, s *subject) []Finding {
	v := s.view
	var out []Finding
	out = append(out, newFinding(LayerAuth, LevelOK, CodeAccess, accessLabel(v.Access), accessDetail(v)))
	if v.Access == wireless.AccessPSK {
		out = append(out, newFinding(LayerAuth, LevelInfo, CodeSharedKey))
	}
	_, status := v.Authorization()
	switch status {
	case wireless.SessionAbsent:
		if want, ok := v.Access.Authenticator(); ok && s.complete(sessionDimension(want)) {
			out = append(out, newFinding(LayerAuth, LevelWarn, CodeNoSession, want.String()))
		}
	case wireless.SessionAmbiguous:
		out = append(out, newFinding(LayerAuth, LevelInfo, CodeAmbiguousSession))
	case wireless.SessionConflict, wireless.SessionUnverified:
		if _, required := v.Access.Authenticator(); required {
			out = append(out, newFinding(LayerAuth, LevelInfo, CodeUnverifiedSession))
		}
	case wireless.SessionUnique:
	}
	if v.Template != nil && v.Template.Legacy() {
		out = append(out, newFinding(LayerAuth, LevelWarn, CodeLegacySecurity, v.Template.Name))
	}
	return out
}

func checkVLAN(_ *Diagnoser, s *subject) []Finding {
	v := s.view
	a, ok := v.Session()
	if !ok {
		return nil
	}
	var out []Finding
	if a.VLANOverridden() {
		out = append(out, newFinding(LayerAuth, LevelInfo, CodeVLANOverride, a.AuthorizedVLAN, a.InitialVLAN))
	}
	if a.AuthorizedVLAN != 0 && v.Client.VLAN != 0 && a.AuthorizedVLAN != v.Client.VLAN {
		out = append(out, newFinding(LayerAuth, LevelWarn, CodeVLANMismatch, v.Client.VLAN, a.AuthorizedVLAN))
	}
	return out
}

func checkAddress(d *Diagnoser, s *subject) []Finding {
	v := s.view
	c := v.Client
	switch c.IPv4Status() {
	case wireless.AddressInvalid, wireless.AddressUnknown, wireless.AddressScoped:
		return []Finding{newFinding(LayerAddress, LevelInfo, CodeIPv4Unknown)}
	case wireless.AddressAbsent:
		if c.Online < d.t.DHCPGrace {
			return nil
		}
		return []Finding{newFinding(LayerAddress, LevelFail, CodeNoIPv4, c.Online.Round(time.Second), c.VLAN)}
	case wireless.AddressPresent:
	}
	if c.IPv4.IsLinkLocalUnicast() {
		return []Finding{newFinding(LayerAddress, LevelFail, CodeLinkLocal, c.IPv4)}
	}
	var others []string
	for ctrl, other := range s.index.IPv4Owners(c.IPv4) {
		if other.MAC == c.MAC {
			continue
		}
		source, _ := s.index.ClientSnapshot(other)
		if other.IPv4Status() != wireless.AddressPresent || !s.comparableClients(source) {
			s.missing(wireless.DimensionClients)
			continue
		}
		others = append(others, other.MAC.H3C()+"@"+ctrl.Label())
	}
	if len(others) == 0 {
		return nil
	}
	return []Finding{newFinding(LayerAddress, LevelWarn, CodeDuplicateIP, c.IPv4, strings.Join(others, ", "))}
}

// A stale association describes history, not simultaneous use of an
// address. Compare both client tables against the same local observation.
func (s *subject) comparableClients(other *wireless.Snapshot) bool {
	if s.snapshot == nil || !s.snapshot.Clients.Status.Complete() {
		return false
	}
	if other == s.snapshot {
		return true
	}
	return other != nil && other.Clients.Status.Complete() && wireless.SessionTimeVerified(s.snapshot.Clients.ObservedAt, other.Clients.ObservedAt)
}

func checkConflicts(_ *Diagnoser, s *subject) []Finding {
	if s.snapshot == nil || len(s.view.Conflicts) == 0 {
		return nil
	}
	asOf := s.snapshot.ConflictTime()
	var latest time.Time
	var n int
	for _, event := range s.view.Conflicts {
		if !event.IP.IsValid() || event.At.IsZero() || event.At.After(asOf) {
			s.missing(wireless.DimensionConflicts)
			continue
		}
		n++
		if event.At.After(latest) {
			latest = event.At
		}
	}
	if n == 0 {
		return nil
	}
	return []Finding{newFinding(LayerAddress, LevelWarn, CodeConflicts, n, latest.Format("2006-01-02 15:04:05"))}
}

func checkBlocked(_ *Diagnoser, s *subject) []Finding {
	var out []Finding
	for _, b := range s.view.Blocked {
		out = append(out, newFinding(LayerControl, LevelFail, CodeBlocked, b.Source))
	}
	return out
}

func checkAP(d *Diagnoser, s *subject) []Finding {
	v := s.view
	ap := v.AP
	if v.Radio != nil && !v.Radio.OperationalKnown() {
		s.missing(wireless.DimensionAccessPoints)
	}
	if ap == nil {
		if v.APConflict || v.Client.APName == "" {
			s.missing(wireless.DimensionAccessPoints)
			return nil
		}
		if s.complete(wireless.DimensionAccessPoints) {
			return []Finding{newFinding(LayerAP, LevelInfo, CodeAPUnknown, v.Client.APName)}
		}
		return nil
	}
	var out []Finding
	if loss, measured := ap.EchoSample(); measured && loss > d.t.EchoLoss {
		out = append(out, newFinding(LayerAP, LevelWarn, CodeEchoLoss, ap.Name, loss*100))
	}
	if ap.Uptime > 0 && ap.Uptime < d.t.RecentReboot {
		out = append(out, newFinding(LayerAP, LevelInfo, CodeAPRebooted, ap.Name, ap.Uptime.Round(time.Minute), ap.RebootReason))
	}
	return out
}

// complete reports whether the station's controller observed dim fully.
func (s *subject) complete(dim evidence.Dimension) bool {
	return s.snapshot != nil && s.coverage.Status(dim) == evidence.StatusComplete
}

func sessionDimension(k wireless.AuthKind) evidence.Dimension {
	if k == wireless.AuthDot1X {
		return wireless.DimensionDot1X
	}
	return wireless.DimensionMAC
}

// accessDetail describes the admission path: who, through which domain
// and servers.
func accessDetail(v *wireless.ClientView) string {
	var parts []string
	if a, ok := v.Session(); ok {
		parts = append(parts, labelled(labelAccount, a.Username), labelled(labelDomain, a.Domain), labelled(labelMethod, a.Method))
	} else if v.Client.Username != "" {
		parts = append(parts, labelled(labelAccount, v.Client.Username))
	}
	parts = append(parts, labelled("SSID", v.Client.SSID), labelled(labelTemplate, v.Chain.Template))
	if v.Chain.Scheme != "" {
		parts = append(parts, labelled("RADIUS", v.Chain.Scheme+" "+strings.Join(v.Chain.Servers, "/")))
	}
	if v.Chain.PortalURL != "" {
		parts = append(parts, labelled("Portal", v.Chain.PortalURL))
	}
	return strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), detailSeparator)
}

func accessLabel(a wireless.AccessMethod) string {
	if a == wireless.AccessUnknown {
		return labelUnknown
	}
	return a.String()
}

func labelled(label, value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return label + " " + value
}
