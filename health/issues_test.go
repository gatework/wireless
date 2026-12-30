package health_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func TestShiftFindingsKeepAllControllers(t *testing.T) {
	t.Parallel()
	a, b, c := snapshot(), snapshot(), snapshot()
	b.Controller.Host, c.Controller.Host = "198.51.100.2", "198.51.100.3"
	c.Clients.Facts[0].MAC, _ = wireless.ParseMAC("0200-5e10-0002")
	a.Clients.Facts = append(a.Clients.Facts, c.Clients.Facts[0])
	// Two down radios on one AP still represent one affected AP.
	a.AccessPoints.Facts[0].Radios = append(a.AccessPoints.Facts[0].Radios, wireless.Radio{ID: 3, Channel: 6})
	ix := wireless.NewIndex(a, b, c)
	in, err := health.New(assess.Policy{}, nil, options())
	if err != nil {
		t.Fatal(err)
	}
	r, err := in.Run(t.Context(), ix, nil)
	if err != nil {
		t.Fatal(err)
	}
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	history := map[*wireless.AccessPoint]health.APHistory{&a.AccessPoints.Facts[1]: {Class: health.APRecentlyIdle}}
	n, macs, watch, verify, down := 0, 0, 0, 0, 0
	seen := map[*assess.Finding]bool{}
	for _, g := range r.Issues(ix, history) {
		for _, item := range g.Occurrences {
			if seen[item.Finding] || item.Finding.Rule != g.Rule || item.Finding.Severity != g.Severity {
				t.Fatal("original findings were duplicated or changed")
			}
			seen[item.Finding] = true
			n++
		}
		switch g.Rule {
		case health.RuleRadioDown:
			down += g.APs
		case health.RuleDuplicateMAC:
			macs = len(g.Occurrences)
			if g.Controllers != 3 {
				t.Fatalf("got %d reporting ACs, want 3", g.Controllers)
			}
		case health.RuleAPNotRunning:
			switch g.Priority {
			case health.PriorityWatch:
				watch += g.APs
			case health.PriorityVerify:
				verify += g.APs
			case health.PriorityAct, health.PriorityImprove:
				t.Fatal("unsupported AP outage inference")
			}
		}
	}
	if down != 3 {
		t.Fatalf("down radios on %d APs, want 3", down)
	}
	after, err := json.Marshal(r)
	if err != nil || !bytes.Equal(before, after) || n != len(r.Findings()) || macs != 2 || watch != 1 || verify != 2 {
		t.Fatalf("err=%v items %d MAC %d watch %d verify %d", err, n, macs, watch, verify)
	}
}
