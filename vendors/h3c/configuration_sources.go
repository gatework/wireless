package h3c

import (
	"context"
	"strings"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netparse/comware"
	"github.com/gatework/wireless"
)

// ConfigSources records declaration lines in a normalized configuration.
// Scope children such as group members share the enclosing section's line.
// The maps are built only for private indexing, never during routine queries.
type ConfigSources struct {
	Controller                                       int
	Timezone                                         string
	OffsetSeconds                                    int
	APs, Groups, Templates, Domains, Radius, Portals map[string]int
	Bindings                                         map[string][]int
	Radios                                           map[RadioView]int
	Blacklist                                        map[wireless.MAC]int
}

// RadioView identifies a numbered or band-specific configuration section.
type RadioView struct {
	AP, Group, Model string
	Radio            int
	Band             string
}

// DecodeConfiguration decodes one witnessed configuration and identifies
// the lines needed to trace typed objects back to that observation.
func DecodeConfiguration(ctx context.Context, o capture.Output) (evidence.Observation[wireless.Configuration], ConfigSources) {
	src := ConfigSources{
		APs: map[string]int{}, Groups: map[string]int{}, Templates: map[string]int{},
		Domains: map[string]int{}, Radius: map[string]int{}, Portals: map[string]int{},
		Bindings: map[string][]int{}, Radios: map[RadioView]int{}, Blacklist: map[wireless.MAC]int{},
	}
	obs, _ := decodeConfiguration(ctx, o, &src)
	return obs, src
}

func (s *ConfigSources) wlan(w comware.WLAN) {
	for _, t := range w.Templates {
		s.Templates[t.Name] = t.Line
	}
	for _, p := range w.Profiles {
		if p.Group != "" {
			s.Groups[p.Group] = p.Line
		} else {
			s.APs[p.AP] = p.Line
		}
		for _, views := range [][]comware.Radio{p.Radios, p.Bands} {
			for _, r := range views {
				model := r.Model
				if p.AP != "" {
					model = p.Model
				}
				view := RadioView{AP: p.AP, Group: p.Group, Model: model, Radio: r.Number, Band: r.Band}
				s.Radios[view] = r.Line
			}
		}
	}
	for _, b := range w.Bindings {
		s.Bindings[b.Name] = append(s.Bindings[b.Name], b.Line)
	}
}

func (s *ConfigSources) section(block section) {
	switch kind, name := sectionName(block.header); kind {
	case "radius scheme":
		s.Radius[name] = block.line
	case "portal web-server":
		s.Portals[name] = block.line
	case "domain":
		s.Domains[name] = block.line
	case "other":
		s.global(block.header, block.line)
	case "":
		for _, l := range block.lines {
			s.global(l, block.line)
		}
	}
}

func (s *ConfigSources) global(l string, n int) {
	if strings.HasPrefix(l, "sysname ") || s.Controller == 0 {
		s.Controller = n
	}
	if z, ok := zone(l); ok {
		s.Timezone, s.OffsetSeconds = time.Time{}.In(z).Zone()
	}
	var c wireless.Configuration
	c.StaticBlacklist = []wireless.MAC{}
	if configuredBlacklist(&c, l) {
		for _, mac := range c.StaticBlacklist {
			s.Blacklist[mac] = n
		}
	}
}
