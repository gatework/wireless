package wireless

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// ServiceFacts describes one template without returning its SSID, any
// credentials, RADIUS addresses, portal URLs or domain names.
type ServiceFacts struct {
	Enabled     *bool  `json:"enabled"`
	VLAN        *int   `json:"vlan"`
	Access      string `json:"access,omitempty"`
	AuthStatus  string `json:"auth_status"`
	Reason      string `json:"reason,omitempty"`
	AuthServers *int   `json:"auth_servers,omitempty"`
}

// ServiceCheck carries the private template name only for a caller to
// derive its controller-scoped object key. Never serialize that name.
type ServiceCheck struct {
	Template string              `json:"-"`
	Checks   []ServiceComparison `json:"checks"`
}

// ServiceComparison contains only enumerated facts or validated VLANs.
// SSIDs are compared byte for byte and never included in the response.
type ServiceComparison struct {
	Rule       string `json:"rule"`
	Verdict    string `json:"verdict"`
	Reason     string `json:"reason,omitempty"`
	Configured string `json:"configured,omitempty"`
	Observed   string `json:"observed,omitempty"`
	Source     string `json:"source,omitempty"`
}

// InspectService presents the configuration of one explicitly named
// template. A configured chain does not establish reachability or a
// successful client session. Callers verify the configuration evidence.
func InspectService(c *Configuration, template string) ServiceFacts {
	out := ServiceFacts{AuthStatus: "unknown"}
	t, ok := namedService(c, template)
	if !ok {
		out.Reason = "template_unverified"
		return out
	}
	if t.Enabled != t.Disabled {
		out.Enabled = new(t.Enabled)
	}
	if validServiceVLAN(t.VLAN) {
		out.VLAN = new(t.VLAN)
	}
	method := t.Access()
	if method == AccessUnknown {
		out.Reason = "access_unverified"
		return out
	}
	out.Access = method.String()
	if !method.Authenticated() {
		out.AuthStatus = "not_applicable"
		return out
	}
	servers := make(map[netip.Addr]struct{})
	out.Reason = inspectChain(c, t, servers)
	if out.Reason == "" && (method == AccessMACPortal || method == AccessPSKMACPortal) {
		// MAC-triggered portal access uses two independent authenticators.
		t.Portal = false
		out.Reason = inspectChain(c, t, servers)
	}
	if out.Reason == "" {
		out.AuthStatus = "configured"
		out.AuthServers = new(len(servers))
	}
	return out
}

func namedService(c *Configuration, name string) (ServiceTemplate, bool) {
	if c == nil || name == "" {
		return ServiceTemplate{}, false
	}
	t, ok := c.Templates[name]
	return t, ok && t.Name == name && !(t.Enabled && t.Disabled)
}

func inspectChain(c *Configuration, t ServiceTemplate, servers map[netip.Addr]struct{}) string {
	chain := c.Chain(t)
	switch {
	case t.Portal && (t.PortalWebServer == "" || PortalEndpoint(chain.PortalURL) == ""):
		return "portal_endpoint_unverified"
	case chain.Domain == "" || c.Domains[chain.Domain].Name != chain.Domain:
		return "auth_domain_unverified"
	case chain.Scheme == "" || c.Radius[chain.Scheme].Name != chain.Scheme:
		return "auth_scheme_unverified"
	case len(chain.Servers) == 0:
		return "auth_server_unverified"
	}
	for _, raw := range chain.Servers {
		addr := RadiusAddress(raw)
		if !addr.IsValid() {
			return "auth_server_unverified"
		}
		servers[addr] = struct{}{}
	}
	return ""
}

// RadiusAddress normalizes an explicit unicast server address. An invalid
// result denotes an unsupported or ambiguous endpoint, never an outage.
func RadiusAddress(raw string) netip.Addr {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" || !addr.Unmap().IsGlobalUnicast() {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// PortalEndpoint returns only the HTTP(S) endpoint. Drop embedded credentials,
// query parameters and fragments before storing a URL in a configuration.
func PortalEndpoint(text string) string {
	if strings.ContainsAny(text, " \t") {
		return ""
	}
	u, err := url.Parse(text)
	if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String()
}

// CompareService compares a unique advertised BSSID with its explicit
// binding in one controller snapshot. The reader verifies observation
// timestamps and identity before calling this pure comparison.
func CompareService(s *Snapshot, bssid MAC) ServiceCheck {
	out := ServiceCheck{Checks: []ServiceComparison{
		{Rule: "service.enabled"}, {Rule: "service.ssid"}, {Rule: "service.vlan"},
		{Rule: "service.akm"}, {Rule: "service.user_auth"},
	}}
	c, t, b, reason := boundService(s, bssid)
	if reason != "" {
		for i := range out.Checks {
			out.Checks[i].Verdict, out.Checks[i].Reason = "unknown", reason
		}
		return out
	}
	out.Template = t.Name
	items := out.Checks
	enabled := ""
	if t.Enabled || t.Disabled {
		enabled = strconv.FormatBool(t.Enabled)
	}
	items[0].compare(enabled, "true", "template_state_unverified")
	items[1].compare(t.SSID, b.SSID, "ssid_unverified")
	items[1].Configured, items[1].Observed = "", ""
	configured, source, gap := c.boundVLAN(s, b, t)
	items[2].Source = source
	if gap == "" {
		gap = "vlan_unverified"
	}
	items[2].compare(serviceVLAN(configured), serviceVLAN(b.VLAN), gap)
	items[3].compare(normalizeAKM(t.AKM), normalizeAKM(b.AKM), "akm_unverified")
	items[4].compare(normalizeUserAuth(t.ClientSecurity), normalizeUserAuth(b.UserAuth), "user_auth_unverified")
	return out
}

func (r *ServiceComparison) compare(configured, observed, missing string) {
	r.Configured, r.Observed = configured, observed
	switch {
	case configured == "" || observed == "":
		r.Verdict, r.Reason = "unknown", missing
	case configured == observed:
		r.Verdict = "match"
	default:
		r.Verdict = "mismatch"
	}
}

func boundService(s *Snapshot, bssid MAC) (*Configuration, ServiceTemplate, *BSS, string) {
	var t ServiceTemplate
	if s == nil || !s.BSS.Status.Complete() || s.BSS.Dimension != DimensionBSS {
		return nil, t, nil, "bss_unverified"
	}
	if bssid.IsZero() || !bssid.Unicast() {
		return nil, t, nil, "bssid_invalid"
	}
	var b *BSS
	for i := range s.BSS.Facts {
		if s.BSS.Facts[i].BSSID == bssid {
			if b != nil {
				return nil, t, nil, "bss_ambiguous"
			}
			b = &s.BSS.Facts[i]
		}
	}
	if b == nil || b.APName == "" || b.RadioID <= 0 {
		return nil, t, nil, "bss_unverified"
	}
	c, ok := s.Config()
	if !ok || !s.Configuration.Status.Complete() || s.Configuration.Dimension != DimensionConfiguration {
		return nil, t, nil, "configuration_unverified"
	}
	t, ok = namedService(c, b.Template)
	if !ok {
		return nil, ServiceTemplate{}, nil, "template_unverified"
	}
	return c, t, b, ""
}
