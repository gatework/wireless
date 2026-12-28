package h3c

import (
	"strings"

	"github.com/gatework/netparse/comware"
	"github.com/gatework/wireless"
)

// The shared Comware decoder owns nesting and attribute validation. Keep
// unqualified bindings too: an AP may inherit the template VLAN even when
// its group declares a different VLAN for the same service.
func serviceBindings(rows []comware.Binding) map[string][]wireless.ServiceBinding {
	if len(rows) == 0 {
		return nil
	}
	byTemplate := make(map[string][]wireless.ServiceBinding)
	for _, row := range rows {
		b := wireless.ServiceBinding{AP: row.AP, Group: row.Group, Model: row.Model, Radio: row.Radio, VLAN: row.VLAN}
		switch row.Band {
		case "2.4g":
			b.Band = wireless.Band2G4
		case "5g":
			b.Band = wireless.Band5G
		case "6g":
			b.Band = wireless.Band6G
		}
		byTemplate[row.Name] = append(byTemplate[row.Name], b)
	}
	return byTemplate
}

// A duplicate definition cannot supply one unambiguous chain. Clear the
// ambiguous record, retaining the map key so further repeats stay invalid.
func serviceSection(cfg *wireless.Configuration, kind, name string, lines []string) bool {
	switch kind {
	case "wlan service-template":
		t, ok := cfg.Templates[name]
		if !ok || !templateState(&t, lines) {
			delete(cfg.Templates, name)
			return false
		}
		cfg.Templates[name] = t
	case "domain":
		d, valid := domain(name, lines)
		if _, ok := cfg.Domains[name]; ok || !valid {
			cfg.Domains[name] = wireless.Domain{}
			return false
		}
		cfg.Domains[name] = d
	case "radius scheme":
		scheme, valid := radiusScheme(name, lines)
		if _, ok := cfg.Radius[name]; ok || !valid {
			cfg.Radius[name] = wireless.RadiusScheme{}
			return false
		}
		cfg.Radius[name] = scheme
	case "portal web-server":
		url, valid := serverEndpoint(lines)
		if _, ok := cfg.PortalServers[name]; ok || !valid {
			cfg.PortalServers[name] = ""
			return false
		}
		cfg.PortalServers[name] = url
	}
	return true
}

// DecodeWLAN supplies positive enable directives, but absence cannot prove
// shutdown. Only the explicit undo directive establishes a disabled state.
func templateState(t *wireless.ServiceTemplate, lines []string) bool {
	var state, akm bool
	for _, line := range lines {
		if !strings.HasPrefix(line, "service-template") && !strings.HasPrefix(line, "undo") &&
			!strings.HasPrefix(line, "akm") && !strings.HasPrefix(line, "client-security") {
			continue
		}
		line = strings.Join(strings.Fields(line), " ")
		switch {
		case line == "service-template enable" || line == "undo service-template enable":
			if state {
				return false
			}
			state = true
			t.Disabled = line == "undo service-template enable"
		case line == "client-security ignore-authorization":
			t.IgnoreAuthorization = true
		case strings.HasPrefix(line, "akm mode "):
			if akm {
				return false
			}
			akm = true
		case line == "service-template" || line == "undo service-template" || strings.HasPrefix(line, "service-template ") || strings.HasPrefix(line, "undo service-template "):
			return false
		}
	}
	return true
}

// Only a single explicit RADIUS selection can establish the corresponding
// link. Other authenticator types do not imply an absent server.
func domain(name string, lines []string) (wireless.Domain, bool) {
	d := wireless.Domain{Name: name, Authentication: map[string]string{}, Methods: map[string]string{}}
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "authentication" {
			continue
		}
		if f[1] != "lan-access" && f[1] != "portal" && f[1] != "default" {
			continue
		}
		if d.Methods[f[1]] != "" || len(f) < 3 {
			return d, false
		}
		switch f[2] {
		case "radius-scheme", "local", "none", "ldap-scheme", "hwtacacs-scheme":
			d.Methods[f[1]] = f[2]
		default:
			d.Methods[f[1]] = "other"
		}
		if f[2] == "radius-scheme" {
			if len(f) < 4 || f[3] == "key" {
				return d, false
			}
			d.Authentication[f[1]] = f[3]
		}
	}
	return d, true
}

func serverEndpoint(lines []string) (string, bool) {
	var endpoint string
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "url" {
			continue
		}
		if len(f) != 2 || endpoint != "" {
			return "", false
		}
		endpoint = wireless.PortalEndpoint(f[1])
		if endpoint == "" {
			return "", false
		}
	}
	return endpoint, true
}

// Read only the endpoint prefix. Inline key data and any subsequent
// options never become part of the configuration model.
func radiusScheme(name string, lines []string) (wireless.RadiusScheme, bool) {
	r := wireless.RadiusScheme{Name: name}
	for _, l := range lines {
		f := endpointFields(l)
		if f[0] == "nas-ip" {
			if wireless.RadiusAddress(f[1]).IsValid() {
				r.NASIP = f[1]
			}
			continue
		}
		if f[0] != "primary" && f[0] != "secondary" || f[1] != "authentication" && f[1] != "accounting" {
			continue
		}
		if !wireless.RadiusAddress(f[2]).IsValid() {
			return r, false
		}
		r.Endpoints = append(r.Endpoints, wireless.RadiusEndpoint{Role: f[0], Service: f[1], Address: f[2]})
		if f[1] == "authentication" {
			r.Authentication = append(r.Authentication, f[2])
		} else {
			r.Accounting = append(r.Accounting, f[2])
		}
	}
	return r, true
}

func endpointFields(line string) [3]string {
	var fields [3]string
	i := 0
	for token := range strings.FieldsSeq(line) {
		if i == 2 && token == "ipv6" {
			continue
		}
		fields[i] = token
		i++
		if i == len(fields) {
			break
		}
	}
	return fields
}
