package cli

import (
	"strconv"
	"strings"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/quality"
)

// Keep negative observations separate from evidence which was never collected.
func observedBool(v *bool) string {
	if v == nil {
		return "-"
	}
	if *v {
		return wordYes
	}
	return msgInspectNo
}

func comparisonCell(verdict, reason string) string {
	result := firstNonEmpty(inspectVerdicts[verdict], verdict)
	if reason != "" {
		result += " · " + inspectionReason(reason)
	}
	return dash(result)
}

func inspectionReason(code string) string {
	return firstNonEmpty(inspectGapLabels[code], inspectCheckReasons[code], comparisonReason(code))
}

func (a *app) renderChecks(v inspectionView, result any) error {
	switch p := result.(type) {
	case inspect.Page[inspect.ConfiguredAP]:
		t := newTable(headInspectConfiguredAP...)
		for _, r := range p.Rows {
			ids := make([]string, len(r.RadioIDs))
			for i, id := range r.RadioIDs {
				ids[i] = strconv.Itoa(id)
			}
			t.add(a.inspectionKey(r.Object.APKey), observedBool(&r.Declared), a.inspectionKey(r.GroupKey), dash(strings.Join(ids, ",")), dash(inspectionReason(r.Issue)))
		}
		return renderBatch(a, v, msgInspectConfiguredAP, p, t)
	case inspect.Page[inspect.ConfiguredService]:
		t := newTable(headInspectServices...)
		for _, r := range p.Rows {
			f := r.Facts
			t.add(a.inspectionKey(r.Object.ObjectKey), observedBool(f.Enabled), optionalInt(f.VLAN), dash(f.Access), comparisonCell(f.AuthStatus, f.Reason), optionalInt(f.AuthServers))
		}
		return renderBatch(a, v, msgInspectServices, p, t)
	case inspect.Page[inspect.APDeployment]:
		t := newTable(headInspectDeployment...)
		for _, r := range p.Rows {
			var group, model string
			for _, c := range r.Checks {
				switch c.Rule {
				case "ap.group":
					group = comparisonCell(c.Verdict, c.Reason)
				case "ap.model":
					model = comparisonCell(c.Verdict, c.Reason)
				}
			}
			t.add(a.inspectionKey(r.Object.APKey), observedBool(r.Configured), observedBool(r.Observed), comparisonCell(r.Presence, ""), dash(r.CAPWAP), dash(group), dash(model))
		}
		return renderBatch(a, v, msgInspectDeployment, p, t)
	case inspect.Page[inspect.CheckedRadio]:
		return a.renderRadioChecks(v, p)
	case inspect.Page[inspect.CheckedService]:
		t := newTable(headInspectService...)
		for _, r := range p.Rows {
			for _, c := range r.Checks {
				t.add(r.BSSID, firstNonEmpty(inspectSettings[c.Rule], c.Rule), dash(c.Configured), dash(c.Observed), dash(c.Source), comparisonCell(c.Verdict, c.Reason))
			}
		}
		return renderBatch(a, v, msgInspectService, p, t)
	case inspect.Page[inspect.Diagnosis]:
		return a.renderDiagnosis(v, p)
	default:
		return op.ErrResult
	}
}

func (a *app) renderRadioChecks(v inspectionView, p inspect.Page[inspect.CheckedRadio]) error {
	t := newTable(headInspectRadioCheck...)
	for _, r := range p.Rows {
		policy := r.Configured.Policy
		for _, c := range r.Checks {
			var expected, observed string
			switch c.Rule {
			case "radio.channel":
				expected, observed = intCell(policy.Channel), optionalInt(r.Observed.Channel)
				if policy.ChannelAuto {
					expected = msgInspectAuto
				}
			case "radio.bandwidth":
				expected, observed = intCell(policy.Bandwidth), optionalInt(r.Observed.Bandwidth)
				if policy.BandwidthAuto {
					expected = msgInspectAuto
				}
			case "radio.enabled":
				expected, observed = observedBool(policy.Enabled), observedBool(r.AdminUp)
			}
			src := r.Configured.Sources[strings.TrimPrefix(c.Rule, "radio.")]
			t.add(intCell(r.Observed.Object.RadioID), firstNonEmpty(inspectSettings[c.Rule], c.Rule), dash(expected), dash(observed), dash(src), comparisonCell(c.Verdict, c.Reason))
		}
	}
	return renderBatch(a, v, msgInspectRadioCheck, p, t)
}

func (a *app) renderDiagnosis(v inspectionView, p inspect.Page[inspect.Diagnosis]) error {
	t := newTable(headInspectDiagnosis...)
	for _, r := range p.Rows {
		c := r.Association
		t.add(a.inspectionKey(c.Object.DeviceKey), a.inspectionKey(c.Object.APKey), intCell(c.Object.RadioID), c.Object.MAC, addrCell(c.IPv4), addrCell(c.IPv6), observedBool(&r.Unique), firstNonEmpty(inspectSessionWords[r.SessionStatus], r.SessionStatus))
	}
	if err := renderBatch(a, v, msgInspectDiagnosis, p, t); err != nil || len(p.Rows) == 0 {
		return err
	}
	if p.Total != 1 || !p.Rows[0].Unique {
		a.printf(msgInspectUnconfirmed)
		return nil
	}
	r := p.Rows[0]
	findings := newTable(headInspectSymptoms...)
	for _, f := range r.Findings {
		basis := msgInspectPending
		if f.Basis == "inferred" && len(f.MissingEvidence) == 0 {
			basis = labelInferred
		}
		label := firstNonEmpty(inspectSymptoms[f.Code], f.Code)
		if f.Code == "quality" {
			if cause := quality.Cause(f.PossibleCause).Word(); cause != "" {
				label += " · " + cause
			}
		}
		findings.add(firstNonEmpty(layerWords[f.Layer], f.Layer), firstNonEmpty(levelWords[f.Level], f.Level), label, basis)
	}
	if len(r.Findings) > 0 {
		if err := findings.render(a.env.Stdout); err != nil {
			return err
		}
	}
	obj := r.Association.Object
	if obj.DeviceKey != "" && obj.MAC != "" {
		a.printf(msgInspectSessions, a.nextCommand("inspect", "auth", "sessions", "--collection-id", p.Scope.CollectionID, "--device-key", obj.DeviceKey, "--target", obj.MAC))
	}
	return nil
}
