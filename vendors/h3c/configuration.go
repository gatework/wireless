package h3c

import (
	"bytes"
	"context"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/parse"

	"github.com/gatework/wireless"
)

// timezone matches "clock timezone <name> add|minus hh:mm:ss".
var timezone = regexp.MustCompile(`^clock timezone (\S+) (add|minus) (\d{1,2}):(\d{2})(?::(\d{2}))?$`)

// section is one top-level configuration block: its header line and the
// indented lines below it, up to the next "#" or top-level line.
type section struct {
	line   int
	header string
	lines  []string
	// indents holds the leading spaces of each line, for nested blocks.
	indents []int
}

// parseConfigurationContext decodes the admission-related part of
// "display current-configuration". Only names, addresses and modes are
// read; key, password and pre-shared-key lines are skipped unread.
func parseConfigurationContext(ctx context.Context, o capture.Output) (evidence.Observation[wireless.Configuration], *time.Location) {
	r := newReply(o)
	if r.sc.Status(true) == evidence.StatusFailed || r.cancelled(ctx) {
		return observe[wireless.Configuration](wireless.DimensionConfiguration, r, nil), nil
	}
	if !utf8.ValidString(o.Raw) || strings.TrimSpace(o.Raw) == "" {
		r.sc.Fail("invalid_configuration")
		return observe[wireless.Configuration](wireless.DimensionConfiguration, r, nil), nil
	}
	content, err := parse.New(ctx, o.Normalized(), parse.Limits{})
	if err != nil {
		r.inputError(err)
		return observe[wireless.Configuration](wireless.DimensionConfiguration, r, nil), nil
	}
	complete := r.completeConfiguration(ctx, content)
	if r.rejected || r.sc.Status(true) == evidence.StatusFailed {
		return observe[wireless.Configuration](wireless.DimensionConfiguration, r, nil), nil
	}
	cfg, loc := configuration(ctx, content, r.sc)
	if r.cancelled(ctx) {
		return observe[wireless.Configuration](wireless.DimensionConfiguration, r, nil), nil
	}
	if !o.OK() || !complete {
		cfg.StaticBlacklist = nil
		r.sc.Issue("incomplete_configuration", 0)
		loc = nil
	} else if cfg.StaticBlacklist == nil {
		r.sc.Issue("invalid_static_blacklist", 0)
	} else {
		slices.SortFunc(cfg.StaticBlacklist, func(a, b wireless.MAC) int { return bytes.Compare(a[:], b[:]) })
		cfg.StaticBlacklist = slices.Compact(cfg.StaticBlacklist)
	}
	return observe(wireless.DimensionConfiguration, r, []wireless.Configuration{cfg}), loc
}

func configuration(ctx context.Context, content *parse.Content, sc *parse.Scanner) (wireless.Configuration, *time.Location) {
	cfg := wireless.Configuration{
		StaticBlacklist: []wireless.MAC{},
		Templates:       map[string]wireless.ServiceTemplate{},
		Domains:         map[string]wireless.Domain{},
		Radius:          map[string]wireless.RadiusScheme{},
		PortalServers:   map[string]string{},
		Groups:          map[string]wireless.APGroup{},
		APs:             map[string]wireless.APConfig{},
	}
	var loc *time.Location
	for s := range sections(ctx, content.Cursor()) {
		global := s.header == "" || configuredBlacklist(&cfg, s.header)
		for _, line := range s.lines {
			if configuredBlacklist(&cfg, line) && !global {
				// A system-view directive nested below another section
				// indicates an ambiguous or missing section boundary.
				cfg.StaticBlacklist = nil
			}
		}
		switch kind, name := sectionName(s.header); kind {
		case "wlan service-template":
			cfg.Templates[name] = serviceTemplate(name, s.lines)
		case "domain":
			cfg.Domains[name] = domain(name, s.lines)
		case "radius scheme":
			cfg.Radius[name] = radiusScheme(name, s.lines)
		case "portal web-server":
			cfg.PortalServers[name] = portalURL(firstValue(s.lines, "url "))
		case "wlan ap-group":
			cfg.Groups[name] = apGroup(name, s)
		case "wlan ap":
			if name == "" {
				sc.Issue("missing_ap_name", s.line)
				continue
			}
			ap := apConfig(name, s)
			cfg.APs[ap.Name] = ap
		case "wlan global-configuration":
			rrm(&cfg.RRM, s.lines)
		case "other":
			globals(&cfg, []string{s.header}, &loc)
			rrm(&cfg.RRM, []string{s.header})
		case "":
			globals(&cfg, s.lines, &loc)
			rrm(&cfg.RRM, s.lines)
		}
	}
	return cfg, loc
}

// A successful transport can still carry an error, a page or a truncated
// transcript. Comware delimits the configuration with '#' and ends it with
// a top-level 'return'. Exports may strip the echo and closing prompt.
func (r *reply) completeConfiguration(ctx context.Context, content *parse.Content) bool {
	var started, echoed, separator, hasStatement, returned, closed bool
	for l := range content.All() {
		if r.cancelled(ctx) {
			return false
		}
		line := strings.TrimSpace(l.Text)
		if line == "" {
			continue
		}
		if rejected(line) {
			r.reject(l.Number)
			return false
		}
		if !started {
			started = true
			if line == CommandConfiguration {
				echoed = true
				continue
			}
			if line != "#" {
				r.sc.Fail("invalid_frame")
				return false
			}
		}
		switch {
		case returned:
			if closed || !promptLine.MatchString(line) {
				r.sc.Fail("mixed_response")
				return false
			}
			closed = true
		case line == "#":
			separator = true
		case strings.TrimRight(l.Text, " \t") == "return":
			returned = true
		case paged(line):
			r.sc.Issue("paged", l.Number)
			return false
		case strings.HasPrefix(line, "display "), promptLine.MatchString(line):
			r.sc.Fail("mixed_response")
			return false
		default:
			hasStatement = true
		}
	}
	return separator && hasStatement && returned && (!echoed || closed)
}

// Only inspect system-view commands. A malformed directive invalidates the
// whole list without retaining any part of the offending line.
func configuredBlacklist(cfg *wireless.Configuration, line string) bool {
	if len(line) < len("wlan") || !strings.EqualFold(line[:4], "wlan") {
		return false
	}
	f := strings.Fields(line)
	if len(f) < 2 || !strings.EqualFold(f[0], "wlan") || !strings.EqualFold(f[1], "static-blacklist") {
		return false
	}
	if cfg.StaticBlacklist == nil {
		return true
	}
	if len(f) < 4 || !strings.EqualFold(f[2], "mac-address") {
		cfg.StaticBlacklist = nil
		return true
	}
	for _, field := range f[3:] {
		m, err := wireless.ParseMAC(field)
		if err != nil || m.IsZero() || !m.Unicast() {
			cfg.StaticBlacklist = nil
			return true
		}
		cfg.StaticBlacklist = append(cfg.StaticBlacklist, m)
	}
	return true
}

// sections yields configuration blocks. Lines before the first header and
// indented lines between "#" markers form header-less blocks of globals.
func sections(ctx context.Context, c *parse.Cursor) func(yield func(section) bool) {
	return func(yield func(section) bool) {
		var cur section
		flush := func() bool {
			if cur.header == "" && len(cur.lines) == 0 {
				return true
			}
			ok := yield(cur)
			cur = section{}
			return ok
		}
		for line, ok := c.Next(); ok; line, ok = c.Next() {
			if ctx.Err() != nil {
				return
			}
			text := strings.TrimRight(line.Text, " \t")
			if text == "return" || paged(strings.TrimSpace(text)) {
				break
			}
			switch {
			case text == CommandConfiguration || strings.TrimSpace(text) == "" || strings.HasPrefix(text, "#"):
				if !flush() {
					return
				}
			case !strings.HasPrefix(text, " ") && !strings.HasPrefix(text, "\t"):
				if !flush() {
					return
				}
				cur.header, cur.line = text, line.Number
			default:
				trimmed := strings.TrimSpace(text)
				if sensitiveSetting(trimmed) {
					continue
				}
				cur.lines = append(cur.lines, trimmed)
				cur.indents = append(cur.indents, len(text)-len(strings.TrimLeft(text, " \t")))
			}
		}
		flush()
	}
}

func sensitiveSetting(text string) bool {
	for first := range strings.FieldsSeq(text) {
		switch strings.ToLower(first) {
		case "key", "password", "preshared-key", "pre-shared-key", "passphrase", "pass-phrase", "secret", "token", "psk":
			return true
		}
		break
	}
	return false
}

// sectionName splits a header into its kind and name for the blocks this
// package reads, or returns empty kind for others.
func sectionName(header string) (kind, name string) {
	if header == "" {
		return "", ""
	}
	if strings.HasPrefix(header, "domain default enable ") {
		return "other", ""
	}
	if header == "wlan ap" {
		return "wlan ap", ""
	}
	if strings.TrimSpace(header) == "wlan global-configuration" {
		return "wlan global-configuration", ""
	}
	for _, k := range []string{"wlan service-template", "wlan ap-group", "wlan ap", "radius scheme", "portal web-server", "domain"} {
		if rest, ok := strings.CutPrefix(header, k+" "); ok {
			return k, strings.TrimSpace(rest)
		}
	}
	return "other", ""
}

func serviceTemplate(name string, lines []string) wireless.ServiceTemplate {
	t := wireless.ServiceTemplate{Name: name}
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "ssid "):
			t.SSID = strings.TrimPrefix(l, "ssid ")
		case strings.HasPrefix(l, "vlan "):
			t.VLAN, _ = strconv.Atoi(strings.TrimPrefix(l, "vlan "))
		case strings.HasPrefix(l, "akm mode "):
			t.AKM = strings.TrimPrefix(l, "akm mode ")
		case strings.HasPrefix(l, "cipher-suite "):
			t.CipherSuites = append(t.CipherSuites, strings.TrimPrefix(l, "cipher-suite "))
		case strings.HasPrefix(l, "security-ie "):
			t.SecurityIEs = append(t.SecurityIEs, strings.TrimPrefix(l, "security-ie "))
		case strings.HasPrefix(l, "client-security authentication-mode "):
			t.ClientSecurity = strings.TrimPrefix(l, "client-security authentication-mode ")
		case l == "client-security ignore-authentication":
			t.IgnoreAuthentication = true
		case strings.HasPrefix(l, "dot1x domain "):
			t.Dot1XDomain = strings.TrimPrefix(l, "dot1x domain ")
		case strings.HasPrefix(l, "mac-authentication domain "):
			t.MACDomain = strings.TrimPrefix(l, "mac-authentication domain ")
		case strings.HasPrefix(l, "portal enable"):
			t.Portal = true
		case strings.HasPrefix(l, "portal domain "):
			t.PortalDomain = strings.TrimPrefix(l, "portal domain ")
		case strings.HasPrefix(l, "portal apply web-server "):
			t.PortalWebServer = strings.TrimPrefix(l, "portal apply web-server ")
		case l == "service-template enable":
			t.Enabled = true
		case l == "bss transition-management enable":
			t.BTM = true
		case l == "undo bss transition-management enable":
			t.BTM = false
		}
	}
	return t
}

// domain reads "authentication <service> radius-scheme <name>" lines.
func domain(name string, lines []string) wireless.Domain {
	d := wireless.Domain{Name: name, Authentication: map[string]string{}}
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) >= 4 && f[0] == "authentication" && f[2] == "radius-scheme" {
			d.Authentication[f[1]] = f[3]
		}
	}
	return d
}

// radiusScheme reads server addresses. The address is the token after
// the role; any key material that follows on the line is never read.
func radiusScheme(name string, lines []string) wireless.RadiusScheme {
	r := wireless.RadiusScheme{Name: name}
	for _, l := range lines {
		// Stop before any inline key material, including on secondary servers.
		var f [3]string
		i := 0
		for field := range strings.FieldsSeq(l) {
			f[i] = field
			i++
			if i == len(f) {
				break
			}
		}
		if f[0] == "nas-ip" && i == 2 {
			r.NASIP = f[1]
		}
		if i < 3 || f[0] != "primary" && f[0] != "secondary" {
			continue
		}
		switch f[1] {
		case "authentication":
			r.Authentication = append(r.Authentication, f[2])
		case "accounting":
			r.Accounting = append(r.Accounting, f[2])
		}
	}
	return r
}

func globals(cfg *wireless.Configuration, lines []string, loc **time.Location) {
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "sysname "):
			cfg.Sysname = strings.TrimPrefix(l, "sysname ")
		case strings.HasPrefix(l, "version "):
			cfg.Version = strings.TrimPrefix(l, "version ")
		case strings.HasPrefix(l, "domain default enable "):
			cfg.DefaultDomain = strings.TrimPrefix(l, "domain default enable ")
		case strings.HasPrefix(l, "clock timezone "):
			if z, ok := zone(l); ok {
				*loc = z
			}
		}
	}
}

// zone builds the fixed zone of a "clock timezone" line.
func zone(line string) (*time.Location, bool) {
	m := timezone.FindStringSubmatch(line)
	if m == nil {
		return nil, false
	}
	h, _ := strconv.Atoi(m[3])
	mi, _ := strconv.Atoi(m[4])
	s, _ := strconv.Atoi(m[5])
	if h >= 24 || mi >= 60 || s >= 60 {
		return nil, false
	}
	offset := h*3600 + mi*60 + s
	if m[2] == "minus" {
		offset = -offset
	}
	return time.FixedZone(m[1], offset), true
}

func firstValue(lines []string, prefix string) string {
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, prefix); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Portal URLs are copied into diagnoses and terminal reports. Keep the
// endpoint but never relay embedded credentials, parameters or fragments.
func portalURL(text string) string {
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
