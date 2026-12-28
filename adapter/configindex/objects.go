package configindex

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

type object struct {
	kind, name, scope, owner, model, band string
	radio, line                           int
	detail                                string
}

// The builder detaches strings that could otherwise keep the entire
// normalized controller response alive through the publication queue.
type builder struct {
	cfg  *wireless.Configuration
	src  h3c.ConfigSources
	rows []object
	err  error
}

func (b *builder) add(o object, detail any) {
	if b.err != nil {
		return
	}
	body, err := json.Marshal(detail)
	if err != nil {
		b.err = fmt.Errorf("wireless: encode %s: %w", o.kind, err)
		return
	}
	o.detail = string(body)
	o.name = strings.Clone(o.name)
	o.owner = strings.Clone(o.owner)
	o.model = strings.Clone(o.model)
	o.band = strings.Clone(o.band)
	b.rows = append(b.rows, o)
}

func (p *projection) build(ctx context.Context, c *wireless.Configuration, src h3c.ConfigSources, d device.Device) error {
	b := builder{cfg: c, src: src, rows: []object{}}
	b.add(object{kind: "controller", name: c.Sysname, model: d.Model, line: src.Controller}, map[string]any{
		"address": d.Mgmt, "inventory_name": d.Name, "version": c.Version, "default_domain": c.DefaultDomain,
		"timezone": src.Timezone, "offset_seconds": src.OffsetSeconds, "rrm": c.RRM,
		"blacklist_known": c.StaticBlacklist != nil,
	})
	b.accessPoints(ctx)
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("wireless: build configuration index: %w", err)
	}
	b.services(ctx)
	for name, domain := range c.Domains {
		if domain.Name != "" {
			b.add(object{kind: "domain", name: name, line: src.Domains[name]}, domain)
		}
	}
	for name, scheme := range c.Radius {
		if scheme.Name != "" {
			b.add(object{kind: "radius", name: name, line: src.Radius[name]}, scheme)
		}
	}
	for name, url := range c.PortalServers {
		if url != "" {
			b.add(object{kind: "portal", name: name, line: src.Portals[name]}, map[string]string{"url": url})
		}
	}
	for _, mac := range c.StaticBlacklist {
		b.add(object{kind: "blacklist", name: mac.String(), line: src.Blacklist[mac]}, struct{}{})
	}
	p.objects = b.rows
	return b.err
}

func (b *builder) accessPoints(ctx context.Context) {
	policies := b.cfg.RadioPolicies()
	for name, a := range b.cfg.APs {
		if ctx.Err() != nil {
			return
		}
		group, _, gap := policies.Binding("", "", name)
		b.add(object{kind: "ap", name: name, model: a.Model, line: b.src.APs[name]},
			map[string]string{"group": group, "issue": gap})
	}
	for name, g := range b.cfg.Groups {
		line := b.src.Groups[name]
		b.add(object{kind: "group", name: name, line: line}, map[string]int{"members": len(g.APs)})
		for _, ap := range g.APs {
			_, declared := b.cfg.APs[ap]
			b.add(object{kind: "group_member", name: ap, scope: "group", owner: name, line: line},
				map[string]bool{"declared": declared})
		}
		for model := range g.Models {
			b.add(object{kind: "group_model", name: model, scope: "group", owner: name, line: line}, struct{}{})
		}
	}
	for view, line := range b.src.Radios {
		if ctx.Err() != nil {
			return
		}
		o := object{kind: "radio", scope: "group", owner: view.Group, model: view.Model, radio: view.Radio, line: line}
		g := b.cfg.Groups[view.Group]
		policy := g.Models[view.Model][view.Radio]
		if view.AP != "" {
			o.scope, o.owner = "ap", view.AP
			policy = b.cfg.APs[view.AP].Radios[view.Radio]
		} else if view.Band != "" {
			o.band = strings.ToUpper(view.Band)
			for band, settings := range g.Bands {
				if band.String() == o.band {
					policy = settings
				}
			}
		}
		b.add(o, policy)
	}
}

type templateDetail struct {
	Declaration wireless.ServiceTemplate `json:"declaration"`
	Facts       wireless.ServiceFacts    `json:"facts"`
	Chain       *wireless.AuthChain      `json:"chain,omitempty"`
	MACChain    *wireless.AuthChain      `json:"mac_chain,omitempty"`
}

func (b *builder) services(ctx context.Context) {
	for name, t := range b.cfg.Templates {
		if ctx.Err() != nil {
			return
		}
		detail := templateDetail{Declaration: t, Facts: wireless.InspectService(b.cfg, name)}
		if t.Access().Authenticated() || t.Portal {
			detail.Chain = new(b.cfg.Chain(t))
		}
		if t.Portal && t.ClientSecurity == "mac" {
			t.Portal = false
			detail.MACChain = new(b.cfg.Chain(t))
		}
		b.add(object{kind: "template", name: name, line: b.src.Templates[name]}, detail)
	}
	for name, bindings := range b.cfg.Bindings {
		_, declared := b.cfg.Templates[name]
		for i, v := range bindings {
			if ctx.Err() != nil {
				return
			}
			o := object{kind: "binding", name: name, scope: "group", owner: v.Group, model: v.Model,
				radio: v.Radio, band: v.Band.String(), line: b.src.Bindings[name][i]}
			if v.AP != "" {
				o.scope, o.owner = "ap", v.AP
			}
			b.add(o, map[string]any{"vlan": v.VLAN, "template_declared": declared})
		}
	}
}
