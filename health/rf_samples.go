package health

import "github.com/gatework/wireless"

// A group density is only meaningful if all potential 5 GHz contributors
// were identified. A single verified 2.4 GHz overlap remains useful even
// when a different radio in the group could not be measured.
type radioGroup struct {
	channels   map[int]int
	incomplete bool
	overlaps   int
	examples   []overlapRadio
}

type overlapRadio struct {
	ap      string
	channel int
}

func channelSamples(s *wireless.Snapshot) (map[string]*radioGroup, bool) {
	groups := make(map[string]*radioGroup)
	complete := true
	for i := range s.AccessPoints.Facts {
		ap := &s.AccessPoints.Facts[i]
		if ap.State == wireless.APIdle {
			continue
		}
		if ap.Group == "" {
			complete = false
			continue
		}
		group := groups[ap.Group]
		if group == nil {
			group = &radioGroup{channels: make(map[int]int)}
			groups[ap.Group] = group
		}
		if !ap.Running() || len(ap.Radios) == 0 {
			complete, group.incomplete = false, true
			continue
		}
		for j := range ap.Radios {
			if !group.observe(ap.Name, &ap.Radios[j]) {
				complete = false
			}
		}
	}
	return groups, complete
}

func (g *radioGroup) observe(ap string, r *wireless.Radio) bool {
	if r.OperationalKnown() && !r.Up {
		return true
	}
	band := r.ReportedBand()
	if band == wireless.Band6G {
		return true
	}
	if !r.OperationalKnown() || band == wireless.BandUnset || wireless.BandOfChannel(r.Channel) != band {
		if band != wireless.Band2G4 {
			g.incomplete = true
		}
		return false
	}
	switch band {
	case wireless.Band5G:
		g.channels[r.Channel]++
	case wireless.Band2G4:
		if r.Channel != 1 && r.Channel != 6 && r.Channel != 11 {
			g.overlaps++
			if len(g.examples) < sampleSize {
				g.examples = append(g.examples, overlapRadio{ap: ap, channel: r.Channel})
			}
		}
	case wireless.Band6G, wireless.BandUnset:
	}
	return true
}

type bandSample struct {
	total, low int
	incomplete bool
}

// A client channel by itself cannot identify the serving band. Require the
// radio link and avoid silently shrinking an AP's sample on a failed join.
func clientBands(links []wireless.ClientView) map[string]bandSample {
	per := make(map[string]bandSample)
	for i := range links {
		v := &links[i]
		c := v.Client
		sample := per[c.APName]
		r := v.Radio
		if v.AP == nil || v.APConflict || r == nil || !r.OperationalKnown() || !r.Up || c.Channel > 0 && r.Channel > 0 && c.Channel != r.Channel {
			sample.incomplete = true
		} else {
			switch r.ReportedBand() {
			case wireless.Band2G4:
				sample.low++
				sample.total++
			case wireless.Band5G:
				sample.total++
			case wireless.Band6G:
				// The rule compares only 2.4 GHz and 5 GHz associations.
			case wireless.BandUnset:
				sample.incomplete = true
			}
		}
		per[c.APName] = sample
	}
	return per
}
