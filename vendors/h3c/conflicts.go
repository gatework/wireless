package h3c

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/wireless"
)

// parseConflicts decodes "display wlan statistics client-ip-conflict":
//
//	IP            New-MAC/APID        Old-MAC/APID        Time
//	192.0.2.123   0200-5e10-0001/56   0200-5e10-0002/14   10-23 18:18:45
//
// The time has no year; it is taken as the latest such time not after the
// collection time, in the controller's zone.
func parseConflicts(ctx context.Context, o capture.Output, loc *time.Location) evidence.Observation[wireless.IPConflict] {
	reply := newReply(o)
	now := o.RecordedAt.In(loc)
	var out []wireless.IPConflict
	for _, l := range reply.body(ctx) {
		if reply.cancelled(ctx) {
			break
		}
		fields := strings.Fields(l.Text)
		switch {
		case len(fields) == 0:
		case fields[0] == "IP" && strings.Contains(l.Text, "MAC/APID"):
		case len(fields) == 5:
			c, ok := conflict(fields, now, loc)
			if !ok {
				reply.sc.Issue(parse.IssueUnparsed, l.Number)
				continue
			}
			out = append(out, c)
		default:
			reply.sc.Issue(parse.IssueUnparsed, l.Number)
		}
	}
	return observe(wireless.DimensionConflicts, reply, out)
}

func conflict(f []string, now time.Time, loc *time.Location) (wireless.IPConflict, bool) {
	ip := addr(f[0])
	newMAC, newAP, ok1 := macAP(f[1])
	oldMAC, oldAP, ok2 := macAP(f[2])
	at, ok3 := yearless(f[3]+" "+f[4], now, loc)
	if !ip.IsValid() || !ok1 || !ok2 || !ok3 {
		return wireless.IPConflict{}, false
	}
	return wireless.IPConflict{IP: ip, NewMAC: newMAC, NewAPID: newAP, OldMAC: oldMAC, OldAPID: oldAP, At: at}, true
}

// macAP splits "0200-5e10-0001/56".
func macAP(text string) (wireless.MAC, int, bool) {
	macText, apText, ok := strings.Cut(text, "/")
	if !ok {
		return wireless.MAC{}, 0, false
	}
	mac, err := wireless.ParseMAC(macText)
	ap, errAP := strconv.Atoi(apText)
	return mac, ap, err == nil && !mac.IsZero() && mac.Unicast() && errAP == nil && ap >= 0
}

// yearless resolves "MM-DD hh:mm:ss" to the latest matching instant not
// after now. When now is unknown the current year of the zero time would
// be meaningless, so the year is left unresolved and parsing fails.
func yearless(text string, now time.Time, loc *time.Location) (time.Time, bool) {
	if now.IsZero() {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("01-02 15:04:05", text, loc)
	if err != nil {
		return time.Time{}, false
	}
	// A Gregorian leap day can be eight years away across a century.
	// time.Date normalizes invalid dates; never turn 02-29 into 03-01.
	for offset := range 9 {
		candidate := time.Date(now.Year()-offset, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, loc)
		if candidate.Day() == t.Day() && candidate.Month() == t.Month() && !candidate.After(now) {
			return candidate, true
		}
	}
	return time.Time{}, false
}

// parseBlocked decodes "display wlan client-security block-mac". Each
// entry line starts with a MAC; lines before the first entry are headers.
func parseBlocked(ctx context.Context, o capture.Output) evidence.Observation[wireless.BlockedMAC] {
	reply := newReply(o)
	var out []wireless.BlockedMAC
	var declared total
	for _, l := range reply.body(ctx) {
		if reply.cancelled(ctx) {
			break
		}
		text := strings.TrimSpace(l.Text)
		if text == "" {
			continue
		}
		if label, value, ok := parse.SplitLabel(text, ":"); ok && strings.EqualFold(label, "Total entries") {
			declared.read(reply.sc, l.Number, value)
			continue
		}
		fields := strings.Fields(text)
		if strings.EqualFold(fields[0], "MAC") || strings.EqualFold(fields[0], "MAC-address") || strings.Trim(text, "- ") == "" {
			continue
		}
		mac, err := wireless.ParseMAC(fields[0])
		if err != nil || mac.IsZero() || !mac.Unicast() {
			reply.sc.Issue(parse.IssueUnparsed, l.Number)
			continue
		}
		out = append(out, wireless.BlockedMAC{MAC: mac, Source: "client-security", Detail: blockDetail(fields[1:])})
	}
	declared.check(reply.sc, len(out))
	return observe(wireless.DimensionBlocked, reply, out)
}
