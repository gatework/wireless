package h3c

import (
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netparse/comware"
	"github.com/gatework/wireless"
)

var (
	antiSticky = regexp.MustCompile(`^sacp anti-sticky enable(?: rssi (\d+))?(?: interval (\d+))?$`)
	// Some releases append a numeric option after the RSSI. Keep the
	// threshold and check the option syntax without assigning it a meaning.
	roamNavigate = regexp.MustCompile(`^option roam-navigation enable rssi (\d+)(?: [a-z][a-z0-9-]* (\d+))?$`)
)

type policyDecoder struct {
	content *parse.Content
	sc      *parse.Scanner
}

// applyProfile interprets only wireless policy. The shared Comware decoder
// owns AP, model and radio view boundaries for all consumers.
func (d policyDecoder) applyProfile(cfg *wireless.Configuration, p comware.Profile) {
	if p.Group != "" {
		g := wireless.APGroup{Name: p.Group, APs: p.APs, Models: map[string]map[int]wireless.RadioPolicy{}}
		for _, m := range p.Models {
			g.Models[m] = map[int]wireless.RadioPolicy{}
		}
		for _, r := range p.Radios {
			d.applyRadio(g.Models[r.Model], r)
		}
		d.applyBands(p, &g)
		cfg.Groups[p.Group] = g
		return
	}
	a := wireless.APConfig{Name: p.AP, Model: p.Model, Radios: map[int]wireless.RadioPolicy{}}
	for _, r := range p.Radios {
		d.applyRadio(a.Radios, r)
	}
	cfg.APs[a.Name] = a
}

// Band views are independent from model-specific numbered radios.
func (d policyDecoder) applyBands(p comware.Profile, g *wireless.APGroup) {
	for _, band := range []wireless.Band{wireless.Band2G4, wireless.Band5G, wireless.Band6G} {
		r, found := p.BandRadio(strings.ToLower(band.String()))
		if !found || len(r.Lines) == 0 {
			continue
		}
		if g.Bands == nil {
			g.Bands = make(map[wireless.Band]wireless.RadioPolicy)
		}
		g.Bands[band] = d.configuredRadio(r)
	}
}

func (d policyDecoder) applyRadio(policies map[int]wireless.RadioPolicy, r comware.Radio) {
	if r.Number > 0 && len(r.Lines) > 0 && policies != nil {
		policies[r.Number] = d.configuredRadio(r)
	}
}

func (d policyDecoder) configuredRadio(r comware.Radio) wireless.RadioPolicy {
	var policy wireless.RadioPolicy
	for _, n := range r.Lines {
		l, ok := d.content.Line(n)
		if !ok || sensitiveSetting(l.Text) {
			continue
		}
		if !radioSetting(&policy, strings.Join(strings.Fields(l.Text), " ")) {
			d.sc.Issue("invalid_radio_policy", n)
			return wireless.RadioPolicy{}
		}
	}
	return policy
}

// radioSetting validates the complete argument of a recognized directive.
// Unrelated radio commands remain outside the admission grammar.
func radioSetting(p *wireless.RadioPolicy, line string) bool {
	switch {
	case line == "radio enable", line == "radio disable":
		p.Enabled = new(line == "radio enable")
	case strings.HasPrefix(line, "sacp anti-sticky enable"):
		m := antiSticky.FindStringSubmatch(line)
		if m == nil {
			return false
		}
		p.AntiSticky = true
		return (m[1] == "" || setCount(&p.AntiStickyRSSI, m[1])) && (m[2] == "" || setCount(&p.AntiStickyInterval, m[2]))
	case strings.HasPrefix(line, "option client reject enable rssi "):
		return setCount(&p.RejectRSSI, strings.TrimPrefix(line, "option client reject enable rssi "))
	case strings.HasPrefix(line, "option roam-navigation enable rssi "):
		m := roamNavigate.FindStringSubmatch(line)
		if m == nil {
			return false
		}
		if _, ok := parseCount(m[2]); m[2] != "" && !ok {
			return false
		}
		return setCount(&p.RoamNavigationRSSI, m[1])
	case strings.HasPrefix(line, "max-power "):
		return setCount(&p.MaxPower, strings.TrimPrefix(line, "max-power "))
	case strings.HasPrefix(line, "channel band-width "):
		return setCount(&p.Bandwidth, strings.TrimPrefix(line, "channel band-width "))
	case line == "option client reject enable rssi", line == "option roam-navigation enable rssi", line == "max-power", line == "channel band-width":
		return false
	case strings.HasPrefix(line, "channel "):
		if value := strings.TrimPrefix(line, "channel "); value != "" && value[0] >= '0' && value[0] <= '9' {
			return setCount(&p.Channel, value)
		}
	}
	return true
}

func setCount(dst *int, value string) bool {
	n, ok := parseCount(value)
	if !ok || *dst != 0 && *dst != n {
		return false
	}
	*dst = n
	return true
}

// rrm reads the controller-wide RRM switches, which Comware prints either
// under "wlan global-configuration" or as global lines.
func rrm(r *wireless.RRM, lines []string) {
	for _, l := range lines {
		switch {
		case l == "wlan band-navigation enable" || l == "band-navigation enable":
			r.BandNavigation = true
		case l == "wlan load-balance enable" || l == "load-balance enable":
			r.LoadBalance = true
		case strings.HasPrefix(l, "calibrate-channel self-decisive enable"):
			r.ChannelCalibration = true
		case strings.HasPrefix(l, "calibrate-power self-decisive enable"):
			r.PowerCalibration = true
		}
	}
}
