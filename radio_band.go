package wireless

import "strings"

// ReportedBand reads one explicit frequency band from the radio type.
// Use it for configuration joins: the same channel number can belong to
// different frequency bands. Missing or ambiguous types return BandUnset.
func (r *Radio) ReportedBand() Band {
	if r == nil {
		return BandUnset
	}
	value := strings.TrimSpace(r.Type)
	if phy, ok := strings.CutPrefix(value, "802.11"); ok {
		// Accept a PHY such as 802.11ax only at a token boundary.
		i := strings.IndexAny(phy, "( \t")
		if i < 1 {
			return BandUnset
		}
		for _, c := range phy[:i] {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
				return BandUnset
			}
		}
		value = strings.TrimSpace(phy[i:])
	}
	if inner, ok := strings.CutPrefix(value, "("); ok {
		inner, ok = strings.CutSuffix(inner, ")")
		if !ok {
			return BandUnset
		}
		value = strings.TrimSpace(inner)
	}
	end := len(value) - len("GHz")
	if end < 1 || !strings.EqualFold(value[end:], "GHz") {
		return BandUnset
	}
	switch strings.TrimSpace(value[:end]) {
	case "2.4":
		return Band2G4
	case "5":
		return Band5G
	case "6":
		return Band6G
	}
	return BandUnset
}
