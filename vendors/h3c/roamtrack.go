package h3c

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/capture"

	"github.com/gatework/wireless"
)

// ErrRoamTrack reports incomplete or unrecognized controller history.
var ErrRoamTrack = errors.New("h3c: incomplete or unrecognized roam-track output")

var (
	createdAt = regexp.MustCompile(`\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}`)
	// trackOnline matches "00hr 48min 46sec" (V7) and "0000:00:02:44"
	// (d:h:m:s, earlier releases).
	trackOnline = regexp.MustCompile(`(?:^|\s)(?:\d+hr \d+min \d+sec|\d+:\d{2}:\d{2}:\d{2})(?:\s|$)`)
)

// RoamTrackCommand returns the command that prints a station's roam
// history on the controller that is its home.
func RoamTrackCommand(mac wireless.MAC) string {
	return "display wlan mobility roam-track mac-address " + mac.H3C()
}

// RoamTrack decodes the roam history table:
//
//	BSSID          Created at           Online time       AC IP address  RID  AP name
//	3ce5-a68d-2280 2016-06-14 11:12:28  00hr 48min 46sec 127.0.0.1      2    ap1
//
// Rows are recognized by a leading BSSID; columns are found by their
// content rather than position, so releases that omit or reorder columns
// still parse. Records are returned oldest first.
func (v *Vendor) RoamTrack(ctx context.Context, o capture.Output) ([]wireless.RoamRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !o.OK() {
		return nil, ErrRoamTrack
	}
	var out []wireless.RoamRecord
	declared := -1
	reply := newReply(o)
	lines := reply.body(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !reply.sc.Status(true).Complete() {
		return nil, ErrRoamTrack
	}
	for _, l := range lines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		text := strings.TrimSpace(l.Text)
		if label, value, ok := strings.Cut(text, ":"); ok && strings.EqualFold(strings.TrimSpace(label), "Total entries") {
			count, ok := parseCount(value)
			if !ok || declared >= 0 {
				return nil, ErrRoamTrack
			}
			declared = count
			continue
		}
		fields := strings.Fields(text)
		if len(fields) == 0 || strings.EqualFold(fields[0], "BSSID") || strings.Trim(text, "- ") == "" || strings.HasSuffix(text, o.Command) && o.Command != "" {
			continue
		}
		bssid, err := wireless.ParseMAC(fields[0])
		if err != nil || bssid.IsZero() || !bssid.Unicast() || len(fields) < 2 {
			return nil, ErrRoamTrack
		}
		row, ok := v.roamRow(bssid, text)
		if !ok {
			return nil, ErrRoamTrack
		}
		out = append(out, row)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if declared < 0 && len(out) == 0 || declared >= 0 && declared != len(out) {
		return nil, ErrRoamTrack
	}
	// The controller prints newest first. Sort by start time when every
	// row has one; otherwise reverse the printed order.
	if slices.ContainsFunc(out, func(r wireless.RoamRecord) bool { return r.CreatedAt.IsZero() }) {
		slices.Reverse(out)
	} else {
		slices.SortStableFunc(out, func(a, b wireless.RoamRecord) int { return a.CreatedAt.Compare(b.CreatedAt) })
	}
	return out, nil
}

func (v *Vendor) roamRow(bssid wireless.MAC, text string) (wireless.RoamRecord, bool) {
	r := wireless.RoamRecord{BSSID: bssid}
	rest := strings.TrimSpace(strings.TrimPrefix(text, strings.Fields(text)[0]))
	if m := createdAt.FindString(rest); m != "" {
		at, err := time.ParseInLocation("2006-01-02 15:04:05", m, v.location)
		if err != nil {
			return wireless.RoamRecord{}, false
		}
		r.CreatedAt = at
		rest = strings.Replace(rest, m, "", 1)
	}
	hasDuration := false
	if m := strings.TrimSpace(trackOnline.FindString(rest)); m != "" {
		r.Online, hasDuration = trackDuration(m)
		if !hasDuration {
			return wireless.RoamRecord{}, false
		}
		rest = strings.Replace(rest, m, "", 1)
	}
	fields := strings.Fields(rest)
	for i, f := range fields {
		a, err := netip.ParseAddr(f)
		if err != nil {
			continue
		}
		r.AC = a
		tail := fields[i+1:]
		if len(tail) > 0 {
			if n, err := strconv.Atoi(tail[0]); err == nil {
				r.RadioID, tail = n, tail[1:]
			}
		}
		r.APName = strings.Join(tail, " ")
		break
	}
	return r, hasDuration || !r.CreatedAt.IsZero() || r.AC.IsValid()
}

// trackDuration parses both online-time spellings.
func trackDuration(s string) (time.Duration, bool) {
	if strings.Contains(s, "hr") {
		return duration(s)
	}
	parts := strings.Split(s, ":")
	if len(parts) != 4 || parts[1] > "23" || parts[2] > "59" || parts[3] > "59" {
		return 0, false
	}
	// Reuse the overflow checks used for association durations.
	return duration(parts[0] + "d" + parts[1] + "h" + parts[2] + "m" + parts[3] + "s")
}
