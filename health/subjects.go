package health

import (
	"strconv"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

// Subjects indexes objects in one immutable, verified sweep. It checks the
// physical identity and availability of a measurement, never today's thresholds.
type Subjects struct {
	model                Controller
	aps                  map[string]*wireless.AccessPoint
	radios               map[string]bool
	clients              map[string]*wireless.Client
	sessions             map[string]wireless.SessionStatus
	bandSamples, signals map[string]bool
	templates            map[string]wireless.ServiceTemplate
	down, policies       map[string]bool
	groups               map[string]wireless.Band
	running              int
}

// NewSubjects uses the same subject encoding as Inspector.Outcomes.
func NewSubjects(s *wireless.Snapshot) *Subjects {
	m := Controller{Snapshot: s, hardware: apHardware(s)}
	x := &Subjects{
		model: m, aps: make(map[string]*wireless.AccessPoint, len(s.AccessPoints.Facts)),
		clients: make(map[string]*wireless.Client, len(s.Clients.Facts)),
		radios:  map[string]bool{}, templates: map[string]wireless.ServiceTemplate{},
		down: map[string]bool{}, groups: map[string]wireless.Band{}, policies: map[string]bool{},
	}
	cfg, configured := s.Config()
	var policies *wireless.RadioPolicies
	if configured && s.Configuration.Status.Complete() && s.AccessPoints.Status.Complete() {
		policies = cfg.RadioPolicies()
	}
	if configured {
		for _, t := range cfg.Templates {
			if t.Enabled {
				x.templates[m.object(m.subject().Child("template", t.Name))] = t
			}
		}
	}
	for i := range s.AccessPoints.Facts {
		ap := &s.AccessPoints.Facts[i]
		if ap.Name == "" {
			continue
		}
		x.addAP(ap, policies)
	}
	groups, _ := channelSamples(s)
	for name, g := range groups {
		subject := m.subject().Child("group", name)
		if !g.incomplete && len(g.channels) > 0 {
			x.groups[m.object(subject.Child("band", wireless.Band5G.String()))] = wireless.Band5G
		}
		if g.overlaps > 0 {
			x.groups[m.object(subject.Child("band", wireless.Band2G4.String()))] = wireless.Band2G4
		}
	}
	x.indexClients(s)
	return x
}

// Supports checks whether the saved pass or failure is possible for this
// observation. A threshold-dependent result may be possible in either direction.
// Duplicate MACs also require an independent witness on a second controller.
func (x *Subjects) Supports(id assess.RuleID, key, status string) bool {
	failed := status == "fail"
	if !failed && status != "pass" {
		return false
	}
	switch id {
	case RuleLicenseLow:
		c := x.model.Snapshot.Capacity
		return key == "controller" && !c.LicensesRemainingUnknown && c.Licenses > 0 && c.LicensesRemaining >= 0 && c.LicensesRemaining <= c.Licenses
	case RuleRecentConflicts:
		return key == "controller" && (!failed || len(x.model.Snapshot.Conflicts.Facts) > 0)
	case RuleRadioBusy:
		return x.radios[key]
	case RuleRadioDown:
		return failed && x.down[key]
	case RuleCochannel:
		band := x.groups[key]
		return band == wireless.Band5G || failed && band == wireless.Band2G4
	case RulePolicyConflict:
		return failed && x.policies[key]
	case RuleClientNoIPv4:
		c := x.clients[key]
		return c != nil && (status == "pass" && c.IPv4Status() == wireless.AddressPresent || status == "fail" && c.IPv4Status() == wireless.AddressAbsent)
	case RuleClientNoSession:
		return status == "pass" && x.sessions[key] == wireless.SessionUnique || status == "fail" && x.sessions[key] == wireless.SessionAbsent
	case RuleDuplicateMAC:
		return failed && x.clients[key] != nil
	case RuleLegacySecurity:
		t, ok := x.templates[key]
		return ok && t.Legacy() == failed
	case RuleSharedKeyOnly:
		t, ok := x.templates[key]
		access := t.Access()
		return ok && access != wireless.AccessUnknown && (access == wireless.AccessPSK) == failed
	case RuleAPNotRunning:
		ap := x.aps[key]
		return ap != nil && ap.State.Known() && ap.Running() != failed
	case RuleAPEchoLoss:
		ap := x.aps[key]
		if ap == nil {
			return false
		}
		_, ok := ap.EchoSample()
		return ok
	case RuleCoverageHole:
		return x.signals[key] && x.aps[key].Running()
	case RuleStickyClients:
		return failed && x.running > 1 && x.signals[key] && x.aps[key].Running()
	case RulePoorQualityShare:
		return x.signals[key] && x.aps[key].Running()
	case RuleBandImbalance:
		return x.bandSamples[key] && dualBand(*x.aps[key])
	}
	return false
}

// SubjectKey returns the private key used by Outcomes. Callers must not
// disclose this path, which may contain serials or deployment labels.
func (r ControllerReport) SubjectKey(s assess.Subject) string {
	return Controller{hardware: r.hardware}.object(s)
}

func (x *Subjects) addAP(ap *wireless.AccessPoint, policies *wireless.RadioPolicies) {
	m := x.model
	subject := m.ap(ap.Name)
	x.aps[m.object(subject)] = ap
	if ap.Running() {
		x.running++
	}
	for _, r := range ap.Radios {
		if !ap.Running() || !r.OperationalKnown() {
			continue
		}
		if r.Measured() {
			x.radios[m.object(subject.Child("radio", strconv.Itoa(r.ID)))] = true
		}
		if !r.Up {
			x.down[m.object(m.subject().Child("band", dashBand(r.Band())))] = true
		}
	}
	if policies != nil {
		issues, _ := roam.CheckPolicyIndexed(policies, ap)
		for _, issue := range issues {
			x.policies[m.object(m.subject().Child("policy", string(issue.Code)))] = true
		}
	}
}

func (x *Subjects) indexClients(s *wireless.Snapshot) {
	if len(s.Clients.Facts) == 0 {
		return
	}
	m := x.model
	for i := range s.Clients.Facts {
		c := &s.Clients.Facts[i]
		if !c.MAC.IsZero() {
			x.clients[m.object(m.client(c.MAC))] = c
		}
	}
	if len(x.aps) == 0 && !s.Configuration.Status.Complete() {
		return
	}
	x.sessions = map[string]wireless.SessionStatus{}
	x.bandSamples, x.signals = map[string]bool{}, map[string]bool{}
	links := wireless.NewIndex(s).ClientLinks(s)
	bands := clientBands(links)
	for name, sample := range bands {
		if !sample.incomplete && sample.total > 0 {
			x.bandSamples[m.object(m.ap(name))] = true
		}
	}
	for _, v := range links {
		if _, required := v.Access.Authenticator(); required && v.AdmissionGap == "" {
			x.sessions[m.object(m.client(v.Client.MAC))] = v.SessionStatus
		}
		if v.AP == nil || v.APConflict {
			continue
		}
		key := m.object(m.ap(v.AP.Name))
		if v.Client.RSSI > 0 {
			x.signals[key] = true
		}
	}
}
