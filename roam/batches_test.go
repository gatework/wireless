package roam_test

import (
	"testing"
	"time"

	"github.com/gatework/wireless/roam"
)

func TestMovementRequiresContinuousEvidence(t *testing.T) {
	t.Parallel()
	a := sight(0, "ac1", "A", 1, 30, time.Hour)
	a.DeviceKey, a.SSID, a.APID = "key", "office", 1
	b, c := a, a
	b.At, b.AP, b.APID = t0.Add(time.Minute), "B", 2
	c.At = t0.Add(time.Minute * 2)
	p := roam.DefaultParams()
	for _, test := range []struct {
		name   string
		change func(*roam.Observation)
	}{
		{"ssid", func(o *roam.Observation) { o.SSID = "guest" }},
		{"unknown_ssid", func(o *roam.Observation) { o.SSID = "" }},
		{"address_reused", func(o *roam.Observation) { o.DeviceKey = "other" }},
		{"ap_replaced", func(o *roam.Observation) { o.AP = "A" }},
		{"partial", func(o *roam.Observation) { o.Incomplete = true }},
	} {
		mid := b
		test.change(&mid)
		if tr := p.Analyze([]roam.Observation{c, mid, a}); tr.PingPong != nil || len(tr.Events) != 0 {
			t.Errorf("%s: %+v", test.name, tr)
		}
	}
	if tr := p.Analyze([]roam.Observation{c, a, b, b}); tr.PingPong == nil || len(tr.Events) != 2 || tr.Sightings != 3 {
		t.Errorf("deduplicated: %+v", tr)
	}
	for _, cut := range []roam.Batch{{Gap: true}, {Complete: map[string]bool{"key": true}}} {
		tracks, err := p.AnalyzeBatches(t.Context(), func(visit func(roam.Batch) error) error {
			for _, batch := range []roam.Batch{{Clients: []roam.Observation{a}}, {Clients: []roam.Observation{b}}, cut, {Clients: []roam.Observation{c}}} {
				if err := visit(batch); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil || len(tracks) != 1 || len(tracks[0].Events) != 1 || tracks[0].PingPong != nil || tracks[0].Insufficient != cut.Gap {
			t.Errorf("cut %+v: %+v %v", cut, tracks, err)
		}
	}
}
