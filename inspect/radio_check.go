package inspect

import (
	"context"
	"strings"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

// CheckedRadio retains the observed radio even when its policy is unavailable.
// Verdict describes a single comparison, never a device health assessment.
type CheckedRadio struct {
	Observed     Radio                        `json:"observed"`
	AdminUp      *bool                        `json:"admin_up"`
	Configured   wireless.ResolvedRadioPolicy `json:"configured"`
	Checks       []RadioComparison            `json:"checks"`
	EvidenceRefs []string                     `json:"evidence_refs"`
}

// RadioComparison is a comparison of a radio policy setting.
type RadioComparison = SettingComparison

// SettingComparison reports a comparison without disclosing raw names.
type SettingComparison struct {
	Rule    string `json:"rule"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
}

// CheckRadios compares explicit declarations for one AP with the corresponding
// measurements in one collection. A missing AP or radio is an evidence gap.
func (r *Reader) CheckRadios(ctx context.Context, q Query) (Page[CheckedRadio], error) {
	if err := ValidateQuery("radio.check", q); err != nil {
		return Page[CheckedRadio]{}, err
	}
	return facts(ctx, r, q, []evidence.Dimension{aps, configDim}, func(ctx context.Context, p *Page[CheckedRadio], s *sweep) error {
		if !s.verified(aps) {
			return ctx.Err()
		}
		for i := range s.snapshot.AccessPoints.Facts {
			if err := ctx.Err(); err != nil {
				return err
			}
			ap := &s.snapshot.AccessPoints.Facts[i]
			if APKey(s.key, ap.Name) != q.APKey {
				continue
			}
			return checkAPRadios(ctx, p, s, q, ap)
		}
		p.gap("ap_not_observed")
		return ctx.Err()
	})
}

func checkAPRadios(ctx context.Context, p *Page[CheckedRadio], s *sweep, q Query, ap *wireless.AccessPoint) error {
	var index *wireless.RadioPolicies
	dims := []evidence.Dimension{aps}
	issue := ""
	switch cfg := s.config(); {
	case cfg == nil:
		issue = "configuration_missing"
	case !s.aligned(aps, configDim):
		issue = "observation_time_mismatch"
	default:
		index = cfg.RadioPoliciesFor(ap.Name)
		dims = append(dims, configDim)
	}
	for _, rd := range ap.Radios {
		if err := ctx.Err(); err != nil {
			return err
		}
		if q.RadioID != 0 && q.RadioID != rd.ID {
			continue
		}
		row := CheckedRadio{Observed: radioRow(s, q.APKey, ap.Running(), rd), AdminUp: rd.AdminUp, EvidenceRefs: s.ids(dims...)}
		if index == nil {
			row.Configured.Issue = issue
		} else {
			// The same channel number can occur in multiple bands.
			row.Configured = index.Resolve(ap.Group, ap.Model, ap.Name, rd.ID, rd.ReportedBand())
		}
		if !ap.Running() {
			p.gap("ap_not_running")
		} else if !rd.OperationalKnown() {
			p.gap("radio_state_unverified")
		}
		row.compare(rd.ChannelMode)
		for _, item := range row.Checks {
			if item.Verdict == "unknown" {
				p.gap(item.Reason)
			}
		}
		if p.take() {
			p.Rows = append(p.Rows, row)
		}
	}
	if p.Total == 0 {
		p.gap("radio_not_observed")
	}
	return ctx.Err()
}

func (r *CheckedRadio) compare(mode string) {
	p := r.Configured.Policy
	r.Checks = []RadioComparison{
		{Rule: "radio.enabled"}, {Rule: "radio.channel"}, {Rule: "radio.bandwidth"},
	}
	if r.Configured.Issue != "" {
		for i := range r.Checks {
			r.Checks[i].Verdict, r.Checks[i].Reason = "unknown", r.Configured.Issue
		}
		return
	}
	admin := &r.Checks[0]
	switch {
	case p.Enabled == nil:
		admin.Verdict, admin.Reason = "not_applicable", "not_declared"
	case r.AdminUp == nil:
		admin.Verdict, admin.Reason = "unknown", "admin_state_unverified"
	default:
		admin.equal(*p.Enabled == *r.AdminUp)
	}
	r.Checks[1].fixed(p.Channel, p.ChannelAuto, r.Observed.Up, r.Observed.Channel, mode)
	r.Checks[2].fixed(p.Bandwidth, p.BandwidthAuto, r.Observed.Up, r.Observed.Bandwidth, "")
}

func (c *SettingComparison) equal(match bool) {
	c.Verdict = "mismatch"
	if match {
		c.Verdict = "match"
	}
}

func (c *SettingComparison) fixed(want int, auto bool, up *bool, got *int, mode string) {
	switch {
	case auto:
		c.Verdict, c.Reason = "not_applicable", "automatic"
	case want == 0:
		c.Verdict, c.Reason = "not_applicable", "not_declared"
	case up == nil || !*up || got == nil:
		c.Verdict, c.Reason = "unknown", "measurement_unverified"
	case strings.EqualFold(mode, "avoid radar"):
		c.Verdict, c.Reason = "not_applicable", "radar_avoidance"
	case mode != "":
		c.Verdict, c.Reason = "unknown", "channel_mode_unverified"
	default:
		c.equal(want == *got)
	}
}
