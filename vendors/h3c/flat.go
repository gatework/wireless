package h3c

import (
	"context"
	"strings"

	"github.com/gatework/netops/v2/parse"
)

// flatSpec describes a list of "Label : value" records that each begin
// with the same label, such as clients, BSSs and authentication sessions.
type flatSpec struct {
	start  string
	count  string
	labels *parse.LabelTable
}

// Split on the first label, never on blank lines: Comware can print a
// blank line inside the username field. A wrapped value is indented more
// deeply than its label. Text in the label column is not a continuation.
func (r *reply) parseFlat(ctx context.Context, spec flatSpec) []*record {
	var records []*record
	var current *record
	var declared total
	var indent int
	for _, l := range r.body(ctx) {
		if r.cancelled(ctx) {
			return nil
		}
		e := classify(l)
		switch e.kind {
		case entryBlank:
		case entrySeparator:
			current = nil
		case entryField:
			if strings.EqualFold(e.label, spec.count) {
				declared.read(r.sc, e.Number, e.value)
				continue
			}
			key, known := spec.labels.Field(e.label)
			if known && key == spec.start {
				current = newRecord(e.Number)
				records = append(records, current)
			}
			if current == nil {
				if spec.labels != bssLabels || !bssHeader(e.label) {
					r.sc.Issue(parse.IssueUnparsed, e.Number)
				}
				continue
			}
			if _, exists := current.values[key]; key == "online" && exists {
				r.sc.Issue("duplicate_online_time", e.Number)
				e.value = ""
			}
			current.rememberAddress(key, e.Number)
			current.set(spec.labels, e.label, e.value)
			indent = e.indent
		case entryText:
			if current == nil || e.indent <= indent {
				r.sc.Issue(parse.IssueUnparsed, e.Number)
				continue
			}
			current.extend(e.value)
		}
	}
	declared.check(r.sc, len(records))
	return records
}

func bssHeader(label string) bool {
	return strings.EqualFold(label, "Max BSS number") || strings.EqualFold(label, "Bound BSS number")
}

func (r *record) rememberAddress(key string, line int) {
	switch key {
	case "ipv4":
		r.ipv4.record(line)
	case "ipv6":
		r.ipv6.record(line)
	}
}
