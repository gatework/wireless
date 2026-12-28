package wireless

import "strconv"

// ServiceBinding is an explicit radio-to-template binding. The service
// name is the key in Configuration.Bindings. VLAN zero denotes inheritance.
type ServiceBinding struct {
	AP    string `json:"ap,omitempty"`
	Group string `json:"group,omitempty"`
	Model string `json:"model,omitempty"`
	Radio int    `json:"radio,omitempty"`
	Band  Band   `json:"band,omitempty"`
	VLAN  int    `json:"vlan,omitempty"`
}

func validServiceVLAN(v int) bool { return v >= 1 && v <= 4094 }

func serviceVLAN(v int) string {
	if validServiceVLAN(v) {
		return strconv.Itoa(v)
	}
	return ""
}

func (c *Configuration) boundVLAN(s *Snapshot, b *BSS, t ServiceTemplate) (vlan int, source, issue string) {
	bindings := c.Bindings[t.Name]
	if len(bindings) == 0 {
		return t.VLAN, "template", ""
	}
	var direct *ServiceBinding
	var groups bool
	for i, entry := range bindings {
		if entry.AP == b.APName && entry.Radio == b.RadioID {
			if direct != nil {
				return 0, "", "binding_ambiguous"
			}
			direct = &bindings[i]
		}
		groups = groups || entry.Group != ""
	}
	// An individual AP radio takes precedence over group radio bindings.
	if direct != nil {
		// A direct binding is sufficient without AP observations, but a
		// contradictory model in a verified AP observation invalidates it.
		if direct.Model != "" && s.AccessPoints.Status.Complete() && s.AccessPoints.Dimension == DimensionAccessPoints {
			ap, ok := s.AccessPoint(b.APName)
			if !ok {
				return 0, "", "ap_unverified"
			}
			if ap.Model != "" && ap.Model != direct.Model {
				return 0, "", "ap_model_mismatch"
			}
		}
		return direct.effectiveVLAN(t.VLAN, "ap_radio")
	}
	if !groups {
		return 0, "", "binding_unverified"
	}
	if !s.AccessPoints.Status.Complete() || s.AccessPoints.Dimension != DimensionAccessPoints {
		return 0, "", "ap_unverified"
	}
	ap, ok := s.AccessPoint(b.APName)
	if !ok {
		return 0, "", "ap_unverified"
	}
	radio, ok := ap.Radio(b.RadioID)
	if !ok {
		return 0, "", "radio_unverified"
	}
	group, model, issue := c.RadioPoliciesFor(ap.Name).Binding(ap.Group, ap.Model, ap.Name)
	if issue != "" {
		return 0, "", issue
	}
	if group == "" {
		return 0, "", "ap_group_unverified"
	}
	// Channels alone are not unique across 2.4 GHz, 5 GHz and 6 GHz.
	return groupVLAN(bindings, group, model, b.RadioID, radio.ReportedBand(), t.VLAN)
}

func (b ServiceBinding) effectiveVLAN(defaultVLAN int, source string) (int, string, string) {
	if b.VLAN == 0 {
		return defaultVLAN, "template", ""
	}
	return b.VLAN, source, ""
}

func groupVLAN(bindings []ServiceBinding, group, model string, radio int, band Band, defaultVLAN int) (vlan int, source, issue string) {
	var match *ServiceBinding
	for i, entry := range bindings {
		if entry.Group != group {
			continue
		}
		switch {
		case entry.Band != BandUnset:
			if band == BandUnset {
				return 0, "", "band_unverified"
			}
			if entry.Band != band {
				continue
			}
			source = "group_band"
		case entry.Radio == radio:
			if entry.Model == "" || model == "" {
				return 0, "", "ap_model_unverified"
			}
			if entry.Model != model {
				continue
			}
			source = "group_radio"
		default:
			continue
		}
		// A group-wide band and model-specific radio have equal priority.
		if match != nil {
			return 0, "", "binding_ambiguous"
		}
		match = &bindings[i]
	}
	if match == nil {
		return 0, "", "binding_unverified"
	}
	return match.effectiveVLAN(defaultVLAN, source)
}
