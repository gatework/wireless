package h3c

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netparse/comware"
	"github.com/gatework/wireless"
)

var (
	rejectRSSI    = regexp.MustCompile(`^option client reject enable rssi (\d+)`)
	antiSticky    = regexp.MustCompile(`^sacp anti-sticky enable(?: rssi (\d+))?(?: interval (\d+))?`)
	roamNavigate  = regexp.MustCompile(`^option roam-navigation enable rssi (\d+)`)
	maxPower      = regexp.MustCompile(`^max-power (\d+)`)
	bandwidth     = regexp.MustCompile(`^channel band-width (\d+)`)
	channelNumber = regexp.MustCompile(`^channel (\d+)$`)
)

// applyProfile interprets only wireless policy. The shared Comware decoder
// owns AP, model and radio view boundaries for all consumers.
func applyProfile(cfg *wireless.Configuration, c *parse.Content, p comware.Profile) {
	if p.Group != "" {
		g := wireless.APGroup{Name: p.Group, APs: p.APs, Models: map[string]map[int]wireless.RadioPolicy{}}
		for _, m := range p.Models {
			g.Models[m] = map[int]wireless.RadioPolicy{}
		}
		for _, r := range p.Radios {
			applyRadio(c, g.Models[r.Model], r)
		}
		cfg.Groups[p.Group] = g
		return
	}
	a := wireless.APConfig{Name: p.AP, Model: p.Model, Radios: map[int]wireless.RadioPolicy{}}
	for _, r := range p.Radios {
		applyRadio(c, a.Radios, r)
	}
	cfg.APs[a.Name] = a
}

func applyRadio(c *parse.Content, policies map[int]wireless.RadioPolicy, r comware.Radio) {
	policy := policies[r.Number]
	for _, n := range r.Lines {
		if l, ok := c.Line(n); ok && !sensitiveSetting(strings.TrimSpace(l.Text)) {
			radioSetting(&policy, strings.TrimSpace(l.Text))
		}
	}
	if len(r.Lines) > 0 {
		policies[r.Number] = policy
	}
}

// radioSetting applies one radio-view line to p.
func radioSetting(p *wireless.RadioPolicy, l string) {
	atoi := func(s string) int {
		n, _ := strconv.Atoi(s)
		return n
	}
	switch {
	case rejectRSSI.MatchString(l):
		p.RejectRSSI = atoi(rejectRSSI.FindStringSubmatch(l)[1])
	case antiSticky.MatchString(l):
		m := antiSticky.FindStringSubmatch(l)
		p.AntiSticky, p.AntiStickyRSSI, p.AntiStickyInterval = true, atoi(m[1]), atoi(m[2])
	case roamNavigate.MatchString(l):
		p.RoamNavigationRSSI = atoi(roamNavigate.FindStringSubmatch(l)[1])
	case maxPower.MatchString(l):
		p.MaxPower = atoi(maxPower.FindStringSubmatch(l)[1])
	case bandwidth.MatchString(l):
		p.Bandwidth = atoi(bandwidth.FindStringSubmatch(l)[1])
	case channelNumber.MatchString(l):
		p.Channel = atoi(channelNumber.FindStringSubmatch(l)[1])
	}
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
