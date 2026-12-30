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
	labels *parse.LabelTable
}

// Split on the first label, never on blank lines: Comware can print a
// blank line inside the username field. A wrapped value is indented more
// deeply than its label. Text in the label column is not a continuation.
func (r *reply) parseFlat(ctx context.Context, spec flatSpec) []*record {
	var records []*record
	var current *record
	var declared total
	var indent, separatorLine int
	for _, l := range r.body(ctx) {
		if r.cancelled(ctx) {
			return nil
		}
		e := classify(l)
		switch e.kind {
		case entryBlank:
		case entrySeparator:
			separatorLine = e.Number
			current = nil
		case entryField:
			key, known := spec.labels.Field(e.label)
			if key == "total" {
				declared.read(r.sc, e.Number, e.value)
				continue
			}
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
			current.rememberAddress(key, e.Number)
			current.set(r.sc, spec.labels, e)
			indent = e.indent
		case entryText:
			if current == nil || e.indent <= indent {
				r.sc.Issue(parse.IssueUnparsed, e.Number)
				continue
			}
			current.extend(e.value)
		}
	}
	// Comware may reply to a station listing with just an echo and a
	// prompt. A separator without rows or a total is only a fragment.
	if declared.line == 0 && len(records) == 0 && r.sc.Status(true).Complete() {
		switch {
		case spec.labels == bssLabels:
			// Max and Bound are independent of the advertised BSS count.
			r.sc.Issue("missing_bss_table", 0)
		case separatorLine != 0:
			r.sc.Issue("missing_station_table", separatorLine)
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
