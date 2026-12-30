package h3c

import (
	"context"
	"maps"
	"math"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/wireless"
)

// apParser walks "display wlan ap all verbose". The layout nests three
// levels by indentation: AP fields at column 0, "Radio N:" sections whose
// fields are indented, and rate/MCS subsections indented further.
type apParser struct {
	sc       *parse.Scanner
	header   map[string]string
	declared total
	aps      []*apRecord
	current  *apRecord
	// radio is the open radio section; section is the open subsection
	// label inside it, and sectionIndent the indent of its header.
	radio         *record
	section       string
	sectionIndent int
}

type apRecord struct {
	fields     *record
	radios     []*record
	roleFields map[string]string
}

// parseAccessPoints decodes the AP list and the license header.
func parseAccessPoints(ctx context.Context, o capture.Output) (evidence.Observation[wireless.AccessPoint], wireless.APCapacity) {
	reply := newReply(o)
	p := &apParser{sc: reply.sc, header: map[string]string{}}
	for _, l := range reply.body(ctx) {
		if reply.cancelled(ctx) {
			break
		}
		p.line(classify(l))
	}
	aps := make([]wireless.AccessPoint, 0, len(p.aps))
	for _, r := range p.aps {
		if reply.cancelled(ctx) {
			break
		}
		ap := r.accessPoint(p.sc)
		if ap.Name == "" {
			p.sc.Issue("missing_ap_name", r.fields.line)
			continue
		}
		aps = append(aps, ap)
	}
	p.declared.check(p.sc, len(p.aps))
	// Unknown headings alone cannot establish an empty inventory.
	if len(p.aps) == 0 && p.declared.line == 0 && p.sc.Status(true) == evidence.StatusComplete {
		p.sc.Issue("missing_ap_table", 0)
	}
	table := observe(wireless.DimensionAccessPoints, reply, aps)
	snap := wireless.Snapshot{AccessPoints: table}
	if snap.AmbiguousIdentity(wireless.DimensionAccessPoints) {
		p.sc.Issue("ambiguous_identity", 0)
		table = observe(wireless.DimensionAccessPoints, reply, aps)
	}
	return table, p.capacity()
}

func (p *apParser) line(e entry) {
	if len(p.aps) != 0 && p.startRadio(e) {
		return
	}
	switch e.kind {
	case entryBlank:
	case entrySeparator:
		// An indented divider inside a radio must not promote the
		// following radio fields to attributes of the AP itself.
		if e.indent == 0 {
			p.current, p.radio = nil, nil
		}
		p.section = ""
	case entryText:
		p.text(e)
	case entryField:
		p.field(e)
	}
}

// startRadio isolates even a malformed heading. Its children belong
// neither to the preceding radio nor to the AP itself.
func (p *apParser) startRadio(e entry) bool {
	label := e.label
	if e.kind == entryText {
		label = e.value
	}
	id, ok := strings.CutPrefix(label, "Radio ")
	if !ok && label != "Radio" {
		return false
	}
	numbered := id != "" && (id[0] >= '0' && id[0] <= '9' || id[0] == '-' || id[0] == '+')
	if !numbered && (e.indent > 0 || e.kind == entryField && e.value != "") {
		return false // e.g. Radio type
	}
	// Comware can separate radio sections with a top-level divider.
	// Only an explicit radio heading can resume the last AP this way.
	p.current = p.aps[len(p.aps)-1]
	p.radio, p.section = newRecord(e.Number), ""
	// Use the same ID domain as the shared Comware configuration decoder.
	n, err := strconv.ParseUint(id, 10, 31)
	if err != nil || n == 0 || e.indent != 0 || e.kind != entryField || e.value != "" {
		p.sc.Issue("invalid_radio_id", e.Number)
		return true
	}
	p.radio.values["id"] = id
	p.current.radios = append(p.current.radios, p.radio)
	return true
}

func (p *apParser) field(e entry) {
	key, _ := apLabels.Field(e.label)
	// Totals and licenses describe the whole table, including when a
	// controller places them after its last AP.
	switch key {
	case "total":
		p.declared.read(p.sc, e.Number, e.value)
		return
	case "connected", "maximum", "licenses", "remaining":
		if old, seen := p.header[key]; seen && old != e.value {
			p.sc.Issue("conflicting_field", e.Number, evidence.Field{Key: "field", Value: key})
			p.header[key] = ""
			return
		}
		p.header[key] = e.value
		return
	}
	if key == "name" && e.indent == 0 {
		p.current = &apRecord{fields: newRecord(e.Number)}
		p.aps = append(p.aps, p.current)
		p.radio, p.section = nil, ""
	}
	if p.current == nil {
		if key != "" {
			p.sc.Issue("misplaced_ap_field", e.Number, evidence.Field{Key: "field", Value: key})
		}
		return
	}
	if p.radio == nil || e.indent == 0 {
		p.radio, p.section = nil, ""
		if key == "tunnel_role" {
			// Preserve the original extra field even for unfamiliar values.
			// Compare aliases in the same normalized form before accepting a role.
			if p.current.roleFields == nil {
				p.current.roleFields = make(map[string]string)
			}
			p.current.roleFields[e.label] = e.value
			e.value = strings.ToLower(e.value)
		}
		p.current.fields.set(p.sc, apLabels, e)
		return
	}
	p.radioField(e)
}

// radioField stores a field of the open radio. A field with no value opens
// a subsection whose deeper-indented children are kept as "Section/Label".
func (p *apParser) radioField(e entry) {
	if p.section != "" && e.indent > p.sectionIndent {
		e.label = p.section + "/" + e.label
		p.radio.set(p.sc, radioLabels, e)
		return
	}
	p.section = ""
	if e.value == "" {
		if _, known := radioLabels.Field(e.label); !known {
			p.section, p.sectionIndent = e.label, e.indent
			return
		}
	}
	p.radio.set(p.sc, radioLabels, e)
	// An administratively enabled radio can be down. The converse
	// cannot establish a trustworthy operational Up.
	if (p.radio.lastKey == "state" || p.radio.lastKey == "admin_state") &&
		p.radio.lower("state") == "up" && p.radio.lower("admin_state") == "down" {
		p.sc.Issue("conflicting_radio_state", e.Number)
		p.radio.values["state"] = ""
	}
}

func (p *apParser) text(e entry) {
	switch {
	case p.radio != nil && e.indent > 0:
		p.radio.extend(e.value)
	case p.current != nil && e.indent > 0:
		p.current.fields.extend(e.value)
	default:
		p.sc.Issue(parse.IssueUnparsed, e.Number)
	}
}

func (p *apParser) count(label string) int {
	n, _ := parseCount(p.header[label])
	return n
}

func (p *apParser) capacity() wireless.APCapacity {
	licenses, totalOK := parseCount(p.header["licenses"])
	remaining, remainingOK := parseCount(p.header["remaining"])
	if !totalOK || remaining > licenses {
		remaining, remainingOK = 0, false
	}
	return wireless.APCapacity{
		Total:                    max(0, p.declared.count),
		Connected:                p.count("connected"),
		Max:                      p.count("maximum"),
		Licenses:                 licenses,
		LicensesRemaining:        remaining,
		LicensesRemainingUnknown: !remainingOK,
	}
}

func (r *apRecord) accessPoint(sc *parse.Scanner) wireless.AccessPoint {
	f := r.fields
	echo, echoOK := parseCount(f.str("echo"))
	lost, lostOK := parseCount(f.str("lost"))
	ap := wireless.AccessPoint{
		Name:                f.str("name"),
		ID:                  f.identifier(sc, "id", math.MaxInt32),
		Group:               f.str("group"),
		State:               wireless.APState(f.str("state")),
		Model:               f.str("model"),
		Serial:              f.str("serial"),
		MAC:                 f.mac("mac"),
		IP:                  addr(f.str("ip")),
		Software:            f.str("software"),
		RebootReason:        f.str("reboot"),
		Power:               f.str("power"),
		Description:         f.str("description"),
		EchoRequests:        echo,
		EchoRequestsUnknown: !echoOK,
		LostEchoesUnknown:   !lostOK || echoOK && lost > echo,
		LostEchoes:          lost,
		EchoLossUnknown:     !echoOK || !lostOK || echo == 0 || lost > echo,
		Extra:               f.extras(),
	}
	// Idle registrations can omit the address. A malformed value must
	// not silently turn into a serial-only identity during comparison.
	if f.str("mac") != "" && (ap.MAC.IsZero() || !ap.MAC.Unicast()) {
		sc.Issue("invalid_mac", f.line)
	}
	if role := wireless.TunnelRole(f.str("tunnel_role")); role.Valid() {
		ap.TunnelRole = role
	}
	if ap.Extra == nil {
		ap.Extra = r.roleFields
	} else {
		maps.Copy(ap.Extra, r.roleFields)
	}
	ap.Online, _ = duration(f.str("online"))
	ap.Uptime, _ = duration(f.str("uptime"))
	for _, rr := range r.radios {
		ap.Radios = append(ap.Radios, radio(rr))
	}
	return ap
}

func radio(r *record) wireless.Radio {
	rd := wireless.NewRadio(r.count("id"))
	state, admin := r.lower("state"), r.lower("admin_state")
	_, hasState := r.values["state"]
	_, hasAdmin := r.values["admin_state"]
	if admin == "up" || admin == "down" {
		rd.AdminUp = new(admin == "up")
		rd.AdministrativeOnly = !hasState
	}
	// Keep administrative-only Up for legacy readers. A reported but
	// blank or conflicting state can never fall back to that value.
	switch {
	case !hasState:
		state = admin
	case state == "up" && hasAdmin && admin != "up":
		state = ""
	}
	if state == "up" || state == "down" {
		rd.Up, rd.StateUnknown = state == "up", false
	}
	rd.BSSID = r.mac("bssid")
	rd.Type = r.str("type")
	rd.Bandwidth = radioWidth(r.str("bandwidth"))
	rd.MaxPower = max(0, radioDBM(r.str("power")))
	rd.NoiseFloor = min(0, radioDBM(r.str("noise")))
	rd.Extra = r.extras()
	if usage, ok := parseCount(strings.TrimSuffix(r.str("usage"), "%")); ok && usage <= 100 {
		rd.Usage, rd.UsageUnknown = usage, false
	}
	rd.Channel, rd.ChannelMode = radioChannel(r.str("channel"))
	return rd
}

// A list of channel widths is not a fixed measurement. Preserve the
// device spelling so consumers can tell those cases apart.
func radioWidth(value string) string {
	width := wireless.Radio{Bandwidth: value}
	if _, ok := width.FixedBandwidth(); ok {
		return value
	}
	switch radioValue(value, "MHz") {
	case "20/40", "20/40/80", "20/40/80/160", "20/40/80/160/320", "20/40/80/160/(80+80)":
		return value
	}
	return ""
}

func radioValue(value, unit string) string {
	if n := len(value) - len(unit); n >= 0 && strings.EqualFold(value[n:], unit) {
		return strings.TrimSpace(value[:n])
	}
	return value
}

// Comware prints a bare dBm value or one with the unit. Require a whole
// signed byte, leaving plausibility thresholds to the measurement layer.
func radioDBM(value string) int {
	n, err := strconv.ParseInt(radioValue(value, "dBm"), 10, 8)
	if err != nil {
		return 0
	}
	return int(n)
}

func radioChannel(value string) (int, string) {
	var mode string
	if pos := strings.IndexAny(value, "(<"); pos >= 0 {
		switch strings.ToLower(value[pos:]) {
		case "(auto)", "<auto>":
			mode = "auto"
		case "(avoid radar)", "<avoid radar>":
			mode = "avoid radar"
		default:
			return 0, ""
		}
		value = strings.TrimSpace(value[:pos])
	}
	n, err := strconv.ParseUint(value, 10, 8)
	if err != nil || n == 0 {
		return 0, ""
	}
	return int(n), mode
}
