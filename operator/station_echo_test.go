package operator

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestStationEchoWindow(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, find, replace string
		valid               bool
	}{
		{"increment", "", "", true},
		{"replacement", "LAB-ONE", "LAB-TWO", false},
		{"reboot", "2 hours", "1 hours", false},
		{"tunnel_restarted", "1 hours", "0 hours", false},
		{"counter_reset", "1020", "20", false},
		{"loss_reset", "12\n", "2\n", false},
		{"impossible", "1020", "1001", false},
		{"backup", "Master", "Backup", false},
		{"no_uptime", "System uptime", "Unknown", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			q, root := windowRequest(t, 1)
			dev := q.Targets[0]
			for n, id := range []string{"before", "gap", "after"} {
				at := q.Start.Add(time.Duration(n) * time.Minute)
				if n == 1 {
					publishWindow(t, root, id, at, windowMember(dev, at, "", ""))
					continue
				}
				m := windowMember(dev, at, "lobby", "Master")
				o := &m.Capture.Outputs[1]
				o.RecordedAt = at.Add(3 * time.Second)
				if n == 0 {
					o.Raw += "System uptime: 2 hours 0 minutes 0 seconds\nOnline time: 1 hours 0 minutes 0 seconds\nEcho requests: 1000\nLost echo responses: 10\n"
				} else {
					o.Raw += "System uptime: 2 hours 2 minutes 0 seconds\nOnline time: 1 hours 2 minutes 0 seconds\nEcho requests: 1020\nLost echo responses: 12\n"
					if tc.find != "" {
						o.Raw = strings.Replace(o.Raw, tc.find, tc.replace, 1)
					}
				}
				m.Receipt = ops.Receipt(dev, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionClients, wireless.DimensionAccessPoints}, m.Capture, cache.SourceCollected, nil)
				publishWindow(t, root, id, at, m)
			}
			w := readWindow(t, q)
			if w.Incomplete || w.Presence == nil || w.Presence.State != "seen_again" || (w.APEcho != nil) != tc.valid {
				t.Fatalf("AP evidence: %+v %+v", w.Presence, w.APEcho)
			}
			if d := w.APEcho; d != nil && (d.Requests != 20 || d.Lost != 2 || d.Before.CollectionID != "before" || d.After.CollectionID != "after" ||
				!d.Before.ObservedAt.Equal(q.Start.Add(3*time.Second)) || !d.After.ObservedAt.Equal(q.Start.Add(123*time.Second))) {
				t.Fatalf("wrong counters or command clocks: %+v", d)
			}
			b, err := json.Marshal(w)
			if err != nil || strings.Contains(string(b), "LAB-ONE") || strings.Contains(string(b), "lobby") || strings.Contains(string(b), "0200-") {
				t.Fatal("private AP identity in result")
			}
		})
	}
}

func TestStationNoNegativeOnCountDrift(t *testing.T) {
	t.Parallel()
	q, root := windowRequest(t, 1)
	d := q.Targets[0]
	m := windowMember(d, q.Start, "", "")
	o := &m.Capture.Outputs[0]
	o.Raw = strings.Replace(o.Raw, "clients: 1", "clients: 2", 1)
	m.Receipt = ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionClients}, m.Capture, cache.SourceCollected, nil)
	publishWindow(t, root, "drift", q.Start, m)
	if got := readWindow(t, q); !got.Incomplete || got.Presence != nil || got.Absences != 0 {
		t.Fatalf("unreliable absence: %+v", got)
	}
}
