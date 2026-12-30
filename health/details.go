package health

import (
	"slices"
	"strconv"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless"
)

// Keep structured operands separate from localized descriptions. Ordinary
// triage needs the APs behind aggregate findings. A historical assessment
// cannot reconstruct measurements from a previously saved pass.
type findingDetail struct {
	policyGap    bool
	count, total int
	affected     []assess.Subject
}

func (c Controller) detail(id assess.RuleID, subject assess.Subject) *findingDetail {
	o := c.observed[id]
	if o == nil {
		return nil
	}
	aggregate := id == RuleRadioDown || id == RulePolicyConflict
	if !o.witnessed && (o.subjects != nil || !aggregate) {
		return nil
	}
	if o.details == nil {
		o.details = make(map[string]*findingDetail)
	}
	key := subject.ObjectKey("controller")
	if o.details[key] == nil {
		o.details[key] = &findingDetail{}
	}
	return o.details[key]
}

func (c Controller) measured(id assess.RuleID, subject assess.Subject, count, total int) {
	if d := c.detail(id, subject); d != nil {
		d.count, d.total = count, total
	}
}

func (r ControllerReport) detail(f assess.Finding) *findingDetail {
	if o := r.observed[f.Rule]; o != nil {
		return o.details[f.Subject.ObjectKey("controller")]
	}
	return nil
}

// Counts returns the operands of a measured finding. A zero total denotes
// an absolute count. Historical decisions carry no reconstructed counts.
func (r ControllerReport) Counts(f assess.Finding) (count, total int, ok bool) {
	d := r.detail(f)
	if d == nil {
		return 0, 0, false
	}
	return d.count, d.total, true
}

// Affected returns the private AP or radio subjects behind a band or policy
// aggregate. Project subjects through the authorized view before export.
func (r ControllerReport) Affected(f assess.Finding) []assess.Subject {
	if d := r.detail(f); d != nil {
		return slices.Clone(d.affected)
	}
	return nil
}

// AppliesToAP identifies rules whose evidence supports AP-level drill-down.
func AppliesToAP(id assess.RuleID) bool {
	switch id {
	case RuleAPNotRunning, RuleAPEchoLoss, RuleRadioBusy, RuleRadioDown, RuleCoverageHole, RulePoorQualityShare, RuleBandImbalance, RuleStickyClients, RulePolicyConflict:
		return true
	}
	return false
}

// APCoverage describes a rule that ran on the controller. Empty means the
// selected AP supplied the necessary evidence, including every eligible radio.
func (r ControllerReport) APCoverage(id assess.RuleID, ap *wireless.AccessPoint) string {
	o := r.observed[id]
	if o == nil || ap == nil || o.timeMismatch {
		return "not_assessed"
	}
	subject := assess.NewSubject("controller", r.Controller.Label()).Child("ap", ap.Name)
	switch id {
	case RuleRadioBusy, RuleRadioDown:
		return radioCoverage(id, ap)
	case RulePolicyConflict:
		if ap.State == wireless.APIdle {
			return "not_applicable"
		}
		d := o.details[subject.ObjectKey("controller")]
		if !ap.Running() || len(ap.Radios) == 0 || d != nil && d.policyGap {
			return "not_assessed"
		}
		return ""
	case RuleBandImbalance:
		if ap.State == wireless.APIdle {
			return "not_applicable"
		}
		if !dualBand(*ap) {
			if !ap.Running() || len(ap.Radios) == 0 || slices.ContainsFunc(ap.Radios, func(v wireless.Radio) bool {
				return !v.OperationalKnown() || v.Up && v.ReportedBand() == wireless.BandUnset
			}) {
				return "not_assessed"
			}
			return "not_applicable"
		}
	}
	if status := o.subjects[r.SubjectKey(subject)]; status == "pass" || status == "fail" {
		return ""
	}
	return "not_assessed"
}

func (c Controller) downRadio(b wireless.Band, name string, id int) {
	if d := c.detail(RuleRadioDown, c.subject().Child("band", dashBand(b))); d != nil {
		d.count++
		d.affected = append(d.affected, c.ap(name).Child("radio", strconv.Itoa(id)))
	}
}

func radioCoverage(id assess.RuleID, ap *wireless.AccessPoint) string {
	if ap.State == wireless.APIdle {
		return "not_applicable"
	}
	if len(ap.Radios) == 0 || !ap.Running() {
		return "not_assessed"
	}
	applicable := false
	for _, v := range ap.Radios {
		if !v.OperationalKnown() {
			return "not_assessed"
		}
		if id == RuleRadioBusy {
			if !v.Up {
				continue
			}
			if !v.Measured() {
				return "not_assessed"
			}
		}
		applicable = true
	}
	if !applicable {
		return "not_applicable"
	}
	return ""
}
