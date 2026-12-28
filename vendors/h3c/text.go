package h3c

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/wireless"
)

var (
	promptLine   = regexp.MustCompile(`^(?:<[^<>\[\][:space:][:cntrl:]]+>|\[[^<>\[\][:space:][:cntrl:]]+\])$`)
	separator    = regexp.MustCompile(`^-{5,}$`)
	durationPart = regexp.MustCompile(`(?i)(\d+)\s*(days?|d|hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s)`)
)

// entryKind classifies one response line.
type entryKind uint8

const (
	entryBlank entryKind = iota
	entrySeparator
	entryField
	entryText
)

// entry is one classified line: a "Label : value" field, a text line that
// is a continuation or a table row, a separator or a blank.
type entry struct {
	parse.Line
	kind   entryKind
	indent int
	label  string
	value  string
}

func classify(l parse.Line) entry {
	text := strings.TrimRight(l.Text, " \t")
	trimmed := strings.TrimLeft(text, " \t")
	e := entry{Line: l, indent: len(text) - len(trimmed)}
	switch {
	case trimmed == "":
		e.kind = entryBlank
	case separator.MatchString(trimmed):
		e.kind = entrySeparator
	default:
		if label, value, ok := parse.SplitLabel(trimmed, ":"); ok {
			e.kind, e.label, e.value = entryField, label, value
			break
		}
		e.kind = entryText
		e.value = strings.TrimSpace(strings.TrimPrefix(trimmed, ":"))
	}
	return e
}

// record accumulates the fields of one device record. Fields named by the
// label table are stored under their canonical name; every other label
// keeps its device spelling in extra.
type record struct {
	line       int
	values     map[string]string
	extra      map[string]string
	ipv4, ipv6 addressField
	// lastKey and lastExtra locate the field a continuation line extends.
	lastKey   string
	lastExtra bool
	wrapped   strings.Builder
}

func newRecord(line int) *record {
	return &record{line: line, values: map[string]string{}, extra: map[string]string{}}
}

func (r *record) set(sc *parse.Scanner, table *parse.LabelTable, e entry) {
	r.wrapped.Reset()
	if key, ok := table.Field(e.label); ok {
		// Address fields have their own duplicate and provenance checks.
		// Single-valued fields must agree, including across label aliases.
		// Keep the empty entry after a conflict so later lines cannot revive it.
		if previous, seen := r.values[key]; seen && key != "ipv4" && key != "ipv6" {
			switch {
			case key == "online":
				sc.Issue("duplicate_online_time", e.Number)
				r.values[key] = ""
			case previous != e.value:
				sc.Issue("conflicting_field", e.Number, evidence.Field{Key: "field", Value: key})
				r.values[key] = ""
			}
			r.lastKey = ""
			return
		}
		r.values[key], r.lastKey, r.lastExtra = e.value, key, false
		return
	}
	if sensitiveLabel(e.label) {
		// A wrapped credential must not extend the preceding public field.
		r.lastKey = ""
		return
	}
	r.extra[e.label], r.lastKey, r.lastExtra = e.value, e.label, true
}

// Unrecognized fields can be reported as metadata. Drop credential-bearing
// labels, including nested radio fields, before saving the value.
func sensitiveLabel(text string) bool {
	for word := range strings.FieldsFuncSeq(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '-' || r == '_' || r == '/' || r == ':' || r == '='
	}) {
		switch strings.ToLower(word) {
		case "password", "key", "passphrase", "secret", "token", "psk":
			return true
		}
	}
	return false
}

func blockDetail(fields []string) string {
	if slices.ContainsFunc(fields, sensitiveLabel) {
		return ""
	}
	return strings.Join(fields, " ")
}

func (r *record) extend(text string) {
	if sensitiveSetting(text) {
		r.lastKey = ""
		return
	}
	if r.lastKey == "" {
		return
	}
	target := r.values
	if r.lastExtra {
		target = r.extra
	}
	// Long wrapped fields can span many lines. Grow once rather than
	// copying the entire prefix for every continuation.
	if r.wrapped.Len() == 0 {
		r.wrapped.WriteString(target[r.lastKey])
	}
	if r.wrapped.Len() != 0 {
		r.wrapped.WriteByte(' ')
	}
	r.wrapped.WriteString(text)
	target[r.lastKey] = r.wrapped.String()
}

// str returns a field's value with device placeholders mapped to empty.
func (r *record) str(key string) string { return clean(r.values[key]) }

// lower returns str lowercased.
func (r *record) lower(key string) string { return strings.ToLower(r.str(key)) }

// akm returns the normalized AKM: "not configured" is an open SSID.
func (r *record) akm(key string) string {
	v := strings.ToLower(strings.TrimSpace(r.values[key]))
	if v == "not configured" {
		return wireless.AKMNone
	}
	return strings.ToLower(clean(v))
}

// An identifier cannot carry units. A malformed prefix must not bind a
// station to the wrong radio, AP or VLAN, even in a partial observation.
func (r *record) identifier(sc *parse.Scanner, key string, limit int) int {
	v := r.str(key)
	if v == "" {
		return 0
	}
	n, ok := parseCount(v)
	if !ok || n == 0 || n > limit {
		sc.Issue("invalid_identifier", r.line, evidence.Field{Key: "field", Value: key})
		return 0
	}
	return n
}

// count accepts whole non-negative counters only. Blank or malformed
// readings are unavailable, never guessed from a numeric prefix.
func (r *record) count(key string) int {
	n, _ := parseCount(r.str(key))
	return n
}

// A missing optional BSSID and an explicitly malformed identifier must
// not establish the same coverage for a station or authentication session.
func (r *record) servingBSSID(sc *parse.Scanner) wireless.MAC {
	if r.str("bssid") == "" {
		return wireless.MAC{}
	}
	m := r.mac("bssid")
	if m.IsZero() || !m.Unicast() {
		sc.Issue("invalid_bssid", r.line)
		return wireless.MAC{}
	}
	return m
}

// mac returns a field parsed as a MAC address, or the zero MAC.
func (r *record) mac(key string) wireless.MAC {
	m, _ := wireless.ParseMAC(r.str(key))
	return m
}

// extras returns the non-empty unnamed fields, or nil.
func (r *record) extras() map[string]string {
	out := map[string]string{}
	for k, v := range r.extra {
		if v = clean(v); v != "" {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// clean trims a value and maps the device's "nothing here" words to "".
func clean(v string) string {
	v = strings.TrimSpace(v)
	switch strings.ToLower(v) {
	case "n/a", "not configured", "not available", "unknown":
		return ""
	}
	return v
}

const (
	kbps = 1_000
	mbps = 1_000_000
	gbps = 1_000_000_000
)

// pair interprets a shared unit suffix on a receive/transmit pair.
// Unitless values use the native unit of their field.
func pair(text string, unit float64) (float64, float64, bool) {
	first, second, ok := strings.Cut(text, "/")
	if !ok {
		return 0, 0, false
	}
	second = strings.TrimSpace(second)
	factor := 1.0
	if strings.HasSuffix(strings.ToLower(second), "bps") {
		scale := 1.0
		second = second[:len(second)-3]
		if n := len(second); n > 0 {
			switch second[n-1] {
			case 'G', 'g':
				scale = gbps
			case 'M', 'm':
				scale = mbps
			case 'K', 'k':
				scale = kbps
			}
			if scale != 1 {
				second = second[:n-1]
			}
		}
		factor = scale / unit
	}
	a, errA := strconv.ParseFloat(strings.TrimSpace(first), 64)
	b, errB := strconv.ParseFloat(strings.TrimSpace(second), 64)
	a, b = a*factor, b*factor
	if errA != nil || errB != nil || !finiteRate(a) || !finiteRate(b) {
		return 0, 0, false
	}
	return a, b, true
}

func finiteRate(n float64) bool {
	return n >= 0 && !math.IsInf(n, 0)
}

// duration parses the three spellings Comware uses for elapsed time:
// "0days 1hours 33minutes 43seconds", "229 days 5 hours 35 minutes 39
// seconds" and "349h 14m 42s".
func duration(text string) (time.Duration, bool) {
	matches := durationPart.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 || strings.TrimSpace(durationPart.ReplaceAllString(text, "")) != "" {
		return 0, false
	}
	var total, previous time.Duration
	for _, m := range matches {
		n, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, false
		}
		var unit time.Duration
		switch strings.ToLower(m[2])[0] {
		case 'd':
			unit = 24 * time.Hour
		case 'h':
			unit = time.Hour
		case 'm':
			unit = time.Minute
		case 's':
			unit = time.Second
		default:
			return 0, false
		}
		if previous != 0 && unit >= previous || int64(n) > (int64(1<<63-1)-int64(total))/int64(unit) {
			return 0, false
		}
		previous = unit
		total += time.Duration(n) * unit
	}
	return total, true
}
