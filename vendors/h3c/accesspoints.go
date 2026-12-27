package h3c

import (
	"context"
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/wireless"
)

var (
	radioHeader = regexp.MustCompile(`^Radio (\d+)$`)
	channelMode = regexp.MustCompile(`\(([^)]*)\)`)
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
	fields *record
	radios []*record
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
		ap := r.accessPoint()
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
	switch e.kind {
	case entryBlank:
	case entrySeparator:
		p.radio, p.section = nil, ""
	case entryText:
		p.text(e)
	case entryField:
		p.field(e)
	}
}

func (p *apParser) field(e entry) {
	if key, ok := apLabels.Field(e.label); ok && key == "name" && e.indent == 0 {
		p.current = &apRecord{fields: newRecord(e.Number)}
		p.aps = append(p.aps, p.current)
		p.radio, p.section = nil, ""
	}
	if p.current == nil {
		name := parse.NormalizeLabel(e.label)
		if name == "total number of aps" {
			p.declared.read(p.sc, e.Number, e.value)
		}
		switch name {
		case "total ap licenses", "remaining local ap licenses", "maximum supported aps", "total number of connected aps":
			if old, seen := p.header[name]; seen && old != e.value {
				p.sc.Issue("conflicting_field", e.Number, evidence.Field{Key: "field", Value: name})
				p.header[name] = ""
				return
			}
		}
		p.header[name] = e.value
		return
	}
	if m := radioHeader.FindStringSubmatch(e.label); m != nil && e.indent == 0 && e.value == "" {
		p.radio, p.section = newRecord(e.Number), ""
		p.radio.values["id"] = m[1]
		p.current.radios = append(p.current.radios, p.radio)
		return
	}
	if p.radio == nil || e.indent == 0 {
		p.radio, p.section = nil, ""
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
	n, _ := number(p.header[label])
	return n
}

func (p *apParser) capacity() wireless.APCapacity {
	licenses, totalOK := parseCount(p.header["total ap licenses"])
	remaining, remainingOK := parseCount(p.header["remaining local ap licenses"])
	if !totalOK || remaining > licenses {
		remaining, remainingOK = 0, false
	}
	return wireless.APCapacity{
		Total:                    p.count("total number of aps"),
		Connected:                p.count("total number of connected aps"),
		Max:                      p.count("maximum supported aps"),
		Licenses:                 licenses,
		LicensesRemaining:        remaining,
		LicensesRemainingUnknown: !remainingOK,
	}
}

func (r *apRecord) accessPoint() wireless.AccessPoint {
	f := r.fields
	echo, echoOK := parseCount(f.str("echo"))
	lost, lostOK := parseCount(f.str("lost"))
	ap := wireless.AccessPoint{
		Name:                f.str("name"),
		ID:                  f.num("id"),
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
	ap.Online, _ = duration(f.str("online"))
	ap.Uptime, _ = duration(f.str("uptime"))
	for _, rr := range r.radios {
		ap.Radios = append(ap.Radios, radio(rr))
	}
	return ap
}

func radio(r *record) wireless.Radio {
	channel := r.str("channel")
	state := r.lower("state")
	// Some firmware only reports administrative state. Never promote
	// a blank operational value or an explicit Down to a measured Up.
	if _, reported := r.values["state"]; !reported {
		state = r.lower("admin_state")
	} else if state == "up" && r.lower("admin_state") == "down" {
		state = ""
	}
	rd := wireless.NewRadio(r.num("id"))
	rd.BSSID = r.mac("bssid")
	if state == "up" || state == "down" {
		rd.Up, rd.StateUnknown = state == "up", false
	}
	rd.Type = r.str("type")
	rd.Bandwidth = r.str("bandwidth")
	rd.MaxPower = r.num("power")
	rd.NoiseFloor = r.num("noise")
	rd.Extra = r.extras()
	if usage, ok := parseCount(strings.TrimSuffix(r.str("usage"), "%")); ok && usage <= 100 {
		rd.Usage, rd.UsageUnknown = usage, false
	}
	rd.Channel, _ = number(channel)
	if m := channelMode.FindStringSubmatch(channel); m != nil {
		rd.ChannelMode = m[1]
	}
	return rd
}
