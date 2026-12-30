package health

import (
	"context"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

// APAlert is one enabled AP or radio rule's finding at its actual subject.
type APAlert struct {
	Rule   assess.RuleID
	Radio  string
	Actual string
}

// APAssessment preserves confirmed findings even if other applicable
// measurements on this AP were unavailable to an enabled rule.
type APAssessment struct {
	Alerts  []APAlert
	Missing bool
}

// APAlerts projects the configured inventory checks onto original AP rows.
// No other table can enable additional rules or change the --abnormal filter.
func (in *Inspector) APAlerts(ctx context.Context, ix *wireless.Index) (map[*wireless.AccessPoint]APAssessment, error) {
	out := make(map[*wireless.AccessPoint]APAssessment)
	for _, s := range ix.Snapshots() {
		if !s.AccessPoints.Status.Complete() || s.AmbiguousIdentity(wireless.DimensionAccessPoints) {
			for i := range s.AccessPoints.Facts {
				out[&s.AccessPoints.Facts[i]] = APAssessment{Missing: true}
			}
			continue
		}
		c := Controller{Snapshot: s, Index: ix, observed: in.observations(true, true)}
		a, err := in.engine.Run(ctx, c, evidence.Cover(s.AccessPoints))
		if err != nil {
			return nil, err
		}
		byName := namedAPs(s)
		r := ControllerReport{Controller: s.Controller, observed: c.observed}
		r.markAPGaps(out, byName)
		for _, f := range a.Findings {
			switch f.Rule {
			case RuleRadioDown:
				// The health report aggregates outages by band. Attribute
				// only the actual affected radios, never the entire band.
				for _, subject := range r.Affected(f) {
					addAPAlert(out, byName, subject, APAlert{Rule: f.Rule})
				}
			case RuleAPNotRunning, RuleAPEchoLoss, RuleRadioBusy:
				addAPAlert(out, byName, f.Subject, APAlert{Rule: f.Rule, Actual: f.Actual})
			}
		}
	}
	return out, ctx.Err()
}

// Only rules that ran and reported a gap can make a row incomplete.
// Idle registrations need no live radio or Echo.
func (r ControllerReport) markAPGaps(out map[*wireless.AccessPoint]APAssessment, aps map[string]*wireless.AccessPoint) {
	for _, rule := range [...]assess.RuleID{RuleAPNotRunning, RuleAPEchoLoss, RuleRadioBusy, RuleRadioDown} {
		if r.observed[rule].missing == "" {
			continue
		}
		for _, ap := range aps {
			if ap != nil && ap.State != wireless.APIdle && r.APCoverage(rule, ap) == "not_assessed" {
				out[ap] = APAssessment{Missing: true}
			}
		}
	}
}

func addAPAlert(out map[*wireless.AccessPoint]APAssessment, aps map[string]*wireless.AccessPoint, subject assess.Subject, alert APAlert) {
	parts := subject.Parts()
	if len(parts) < 2 || parts[1].Kind != "ap" {
		return
	}
	if len(parts) > 2 && parts[2].Kind == "radio" {
		alert.Radio = parts[2].Key
	}
	if ap := aps[parts[1].Key]; ap != nil {
		report := out[ap]
		report.Alerts = append(report.Alerts, alert)
		out[ap] = report
	}
}
