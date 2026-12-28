package h3c

import (
	"math"
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netparse/comware"
	"github.com/gatework/wireless"
)

var (
	antiSticky = regexp.MustCompile(`^sacp anti-sticky enable(?: rssi (\d+))?(?: interval (\d+))?( forced-logoff)?$`)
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
			return wireless.RadioPolicy{Invalid: true}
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
	case line == "sacp anti-sticky" || strings.HasPrefix(line, "sacp anti-sticky "):
		return stickySetting(p, line)
	case line == "option client reject" || strings.HasPrefix(line, "option client reject "):
		return rejectSetting(p, line)
	case line == "option roam-navigation" || strings.HasPrefix(line, "option roam-navigation "):
		return navigationSetting(p, line)
	case strings.HasPrefix(line, "max-power "):
		return setCount(&p.MaxPower, strings.TrimPrefix(line, "max-power ")) && p.MaxPower <= math.MaxInt8
	case strings.HasPrefix(line, "channel band-width "):
		return widthSetting(p, strings.TrimPrefix(line, "channel band-width "))
	case line == "channel", line == "channel band-width", line == "max-power":
		return false
	case line == "channel auto", line == "channel auto lock", line == "channel auto unlock":
		if p.Channel != 0 || p.ChannelAuto {
			return false
		}
		p.ChannelAuto = true
	case strings.HasPrefix(line, "channel auto-select "):
		// A channel list constrains selection. It does not set a fixed channel.
		return true
	case strings.HasPrefix(line, "channel "):
		return !p.ChannelAuto && setCount(&p.Channel, strings.TrimPrefix(line, "channel ")) && p.Channel <= math.MaxUint8
	}
	return true
}

func stickySetting(p *wireless.RadioPolicy, line string) bool {
	if p.AntiStickyDisabled {
		return false
	}
	// Some controllers print the parameters as separate lines in the same
	// radio view. They do not, on their own, turn the feature on.
	if value, ok := strings.CutPrefix(line, "sacp anti-sticky interval "); ok {
		return stickyInterval(p, value)
	}
	if value, ok := strings.CutPrefix(line, "sacp anti-sticky rssi "); ok {
		return p.AntiStickyRSSI == 0 && setRSSI(&p.AntiStickyRSSI, value)
	}
	if p.AntiSticky {
		return false
	}
	if line == "sacp anti-sticky disable" {
		p.AntiStickyDisabled = true
		return p.AntiStickyInterval == 0 && p.AntiStickyRSSI == 0
	}
	m := antiSticky.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	p.AntiSticky = true
	p.AntiStickyForced = m[3] != ""
	return (m[1] == "" || p.AntiStickyRSSI == 0 && setRSSI(&p.AntiStickyRSSI, m[1])) &&
		(m[2] == "" || stickyInterval(p, m[2]))
}

func stickyInterval(p *wireless.RadioPolicy, value string) bool {
	return p.AntiStickyInterval == 0 && setCount(&p.AntiStickyInterval, value) && p.AntiStickyInterval <= 10
}

func rejectSetting(p *wireless.RadioPolicy, line string) bool {
	if p.RejectDisabled || p.RejectDefault || p.RejectRSSI != 0 {
		return false
	}
	switch line {
	case "option client reject disable":
		p.RejectDisabled = true
	case "option client reject enable":
		p.RejectDefault = true
	default:
		value, ok := strings.CutPrefix(line, "option client reject enable rssi ")
		return ok && setRSSI(&p.RejectRSSI, value)
	}
	return true
}

func navigationSetting(p *wireless.RadioPolicy, line string) bool {
	if p.RoamNavigationDisabled || p.RoamNavigationRSSI != 0 {
		return false
	}
	if line == "option roam-navigation disable" {
		p.RoamNavigationDisabled = true
		return true
	}
	m := roamNavigate.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	if _, ok := parseCount(m[2]); m[2] != "" && !ok {
		return false
	}
	return setCount(&p.RoamNavigationRSSI, m[1]) && p.RoamNavigationRSSI <= 50
}

func widthSetting(p *wireless.RadioPolicy, value string) bool {
	switch value {
	case "40 auto-switch":
		if p.Bandwidth != 0 {
			return false
		}
		p.BandwidthAuto = true
		return true
	case "20", "40", "80", "160", "320":
		return !p.BandwidthAuto && setCount(&p.Bandwidth, value)
	}
	return false
}

func setRSSI(dst *int, value string) bool {
	return setCount(dst, value) && *dst >= 5 && *dst <= 100
}

func setCount(dst *int, value string) bool {
	n, ok := parseCount(value)
	if !ok || n == 0 || *dst != 0 && *dst != n {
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
