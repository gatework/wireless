package wireless

import "slices"

// Configuration is the part of the controller configuration that explains
// how stations are admitted: service templates, authentication domains,
// RADIUS schemes and portal servers. Secrets are never parsed or kept.
type Configuration struct {
	Sysname       string                     `json:"sysname,omitempty"`
	Version       string                     `json:"version,omitempty"`
	DefaultDomain string                     `json:"default_domain,omitempty"`
	Templates     map[string]ServiceTemplate `json:"templates"`
	// Bindings contains explicit radio bindings grouped by template name.
	Bindings map[string][]ServiceBinding `json:"bindings,omitempty"`
	Domains  map[string]Domain           `json:"domains"`
	Radius   map[string]RadiusScheme     `json:"radius"`
	// PortalServers maps a portal web server name to its URL.
	PortalServers map[string]string `json:"portal_servers,omitempty"`
	// Groups and APs carry the per-radio roaming and RF policy.
	Groups map[string]APGroup  `json:"groups,omitempty"`
	APs    map[string]APConfig `json:"aps,omitempty"`
	RRM    RRM                 `json:"rrm"`
	// StaticBlacklist lists configured station MACs. Nil means that the
	// configuration did not establish the list; an empty slice is an answer.
	StaticBlacklist []MAC `json:"static_blacklist,omitzero"`
}

// TemplateForSSID returns a template only when one enabled template
// advertises the given SSID. Use the BSS binding to resolve a shared SSID.
func (c *Configuration) TemplateForSSID(ssid string) (ServiceTemplate, bool) {
	var match ServiceTemplate
	found := false
	for name, t := range c.Templates {
		if !t.Enabled || t.Disabled || name == "" || t.Name != name || ssid == "" || t.SSID != ssid {
			continue
		}
		if found {
			return ServiceTemplate{}, false
		}
		match, found = t, true
	}
	return match, found
}

// Chain resolves the authentication path for a template: the domain used
// by its authenticator and the RADIUS scheme that domain points at.
func (c *Configuration) Chain(t ServiceTemplate) AuthChain {
	chain := AuthChain{Template: t.Name, Access: t.Access()}
	chain.Domain = t.Domain()
	if chain.Domain == "" {
		chain.Domain = c.DefaultDomain
	}
	if t.Portal {
		chain.PortalURL = c.PortalServers[t.PortalWebServer]
	}
	d, ok := c.Domains[chain.Domain]
	if !ok {
		return chain
	}
	service := "lan-access"
	if t.Portal {
		service = "portal"
	}
	scheme, specific := d.Authentication[service]
	if !specific && d.Methods[service] == "" {
		scheme = d.Authentication["default"]
	}
	chain.Scheme = scheme
	if r, ok := c.Radius[chain.Scheme]; ok {
		chain.Servers = slices.Clone(r.Authentication)
	}
	return chain
}

// ServiceTemplate is one wlan service-template: the SSID and how stations
// on it are secured and authenticated.
type ServiceTemplate struct {
	Name    string `json:"name"`
	SSID    string `json:"ssid"`
	VLAN    int    `json:"vlan,omitempty"`
	Enabled bool   `json:"enabled"`
	// Disabled is true only for an explicit service shutdown. Neither flag
	// set means this observation did not establish the administrative state.
	Disabled bool `json:"disabled,omitempty"`
	// AKM is "dot1x", "psk", or [AKMNone]. Empty means unreported.
	AKM          string   `json:"akm,omitempty"`
	CipherSuites []string `json:"cipher_suites,omitempty"`
	SecurityIEs  []string `json:"security_ies,omitempty"`
	// ClientSecurity is the user authentication mode: "dot1x", "mac" or
	// empty.
	ClientSecurity string `json:"client_security,omitempty"`
	// IgnoreAuthentication admits a station even when MAC authentication
	// fails, which with a portal is the MAC-trigger pattern.
	IgnoreAuthentication bool `json:"ignore_authentication,omitempty"`
	// IgnoreAuthorization is separate from accepting a failed authentication.
	IgnoreAuthorization bool   `json:"ignore_authorization,omitempty"`
	Dot1XDomain         string `json:"dot1x_domain,omitempty"`
	MACDomain           string `json:"mac_domain,omitempty"`
	Portal              bool   `json:"portal,omitempty"`
	PortalDomain        string `json:"portal_domain,omitempty"`
	PortalWebServer     string `json:"portal_web_server,omitempty"`
	// BTM is 802.11v BSS transition management, which lets the controller
	// ask a station to roam.
	BTM bool `json:"btm,omitempty"`
}

// Access classifies admission only when reported modes agree. Omitted
// AKM and user authentication do not prove an open network.
func (t ServiceTemplate) Access() AccessMethod {
	akm, auth := normalizeAKM(t.AKM), normalizeUserAuth(t.ClientSecurity)
	switch {
	case t.AKM != "" && akm == "", t.ClientSecurity != "" && auth == "", auth == "oui":
		return AccessUnknown
	case akm == "802.1x" && auth != "" && auth != "802.1x":
		return AccessUnknown
	case akm == "psk" && auth == "802.1x":
		return AccessUnknown
	case t.Portal && akm == "psk" && auth == "mac":
		return AccessPSKMACPortal
	case t.Portal && (akm == "802.1x" || akm == "psk" || auth == "802.1x"):
		return AccessUnknown
	}
	return classifyAccess(akm, auth, t.Portal)
}

func normalizeAKM(text string) string {
	switch text {
	case "dot1x", "802.1x":
		return "802.1x"
	case "psk", AKMNone:
		return text
	}
	return ""
}

func normalizeUserAuth(text string) string {
	switch text {
	case "dot1x", "802.1x":
		return "802.1x"
	case "mac", "bypass", "oui":
		return text
	}
	return ""
}

// Domain returns the authentication domain the template's authenticator
// uses, or empty for the global default.
func (t ServiceTemplate) Domain() string {
	switch {
	case t.Portal:
		return t.PortalDomain
	case normalizeUserAuth(t.ClientSecurity) == "802.1x" || t.ClientSecurity == "" && normalizeAKM(t.AKM) == "802.1x":
		return t.Dot1XDomain
	case t.ClientSecurity == "mac":
		return t.MACDomain
	}
	return ""
}

// Legacy reports whether the template still offers TKIP or WPA(1), which
// slows every station on the BSS to legacy rates and weakens security.
func (t ServiceTemplate) Legacy() bool {
	return slices.Contains(t.CipherSuites, "tkip") || slices.Contains(t.SecurityIEs, "wpa")
}

// Domain is one ISP domain: which scheme serves each access service.
type Domain struct {
	Name string `json:"name"`
	// Methods records explicit non-RADIUS selections too, so they cannot
	// accidentally inherit a RADIUS default.
	Methods map[string]string `json:"methods,omitempty"`
	// Authentication maps a service ("lan-access", "portal") to a scheme.
	Authentication map[string]string `json:"authentication,omitempty"`
}

// RadiusEndpoint records the declared role independently of input order.
type RadiusEndpoint struct {
	Role    string `json:"role"`
	Service string `json:"service"`
	Address string `json:"address"`
}

// RadiusScheme is one RADIUS scheme; only addresses, never keys.
type RadiusScheme struct {
	Name      string           `json:"name"`
	Endpoints []RadiusEndpoint `json:"endpoints,omitempty"`
	// Authentication lists the primary then secondary servers.
	Authentication []string `json:"authentication,omitempty"`
	Accounting     []string `json:"accounting,omitempty"`
	NASIP          string   `json:"nas_ip,omitempty"`
}

// AuthChain is the resolved authentication path of one SSID.
type AuthChain struct {
	Template  string       `json:"template"`
	Access    AccessMethod `json:"access"`
	Domain    string       `json:"domain,omitempty"`
	Scheme    string       `json:"scheme,omitempty"`
	Servers   []string     `json:"servers,omitempty"`
	PortalURL string       `json:"portal_url,omitempty"`
}
