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

func TestRecoveryAfterMissingPoll(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                 string
		points               []string
		events               int
		insufficient, bounce bool
	}{
		{"first sample", []string{"A", "B", "", "A"}, 1, true, false},
		{"new continuous segment", []string{"X", "", "A", "B", "A"}, 2, false, true},
		{"two gaps", []string{"X", "", "Y", "", "A", "B", "A"}, 2, false, true},
		{"no cross-gap return", []string{"A", "B", "", "B", "A"}, 2, false, false},
		{"gap with partial claims", []string{"A", "B", "partial", "B", "A"}, 2, false, false},
		{"first sighting in partial batch", []string{"partial", "A", "B", "A"}, 2, false, true},
		{"ends in gap", []string{"A", "B", "A", ""}, 2, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tracks, err := roam.DefaultParams().AnalyzeBatches(t.Context(), func(visit func(roam.Batch) error) error {
				for i, ap := range tc.points {
					batch := roam.Batch{Gap: ap == "" || ap == "partial"}
					if ap != "" {
						o := sight(i, "ac1", ap, 1, 30, time.Hour)
						o.DeviceKey, o.SSID = "key", "office"
						batch.Clients = []roam.Observation{o}
					}
					if err := visit(batch); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil || len(tracks) != 1 {
				t.Fatalf("tracks=%+v err=%v", tracks, err)
			}
			tr := tracks[0]
			if !tr.HasGaps || tr.Insufficient != tc.insufficient || len(tr.Events) != tc.events || (tr.PingPong != nil) != tc.bounce {
				t.Fatalf("recovery: %+v", tr)
			}
			if tc.bounce && tr.PingPong.Bounces != 1 {
				t.Errorf("unexpected bounces: %+v", tr.PingPong)
			}
		})
	}
}

func TestReturnRequiresOriginalControllerAndAP(t *testing.T) {
	t.Parallel()
	start := sight(0, "ac1", "lobby", 1, 30, time.Hour)
	middle := sight(1, "ac2", "lobby", 1, 30, time.Hour)
	start.DeviceKey, start.SSID, start.APID = "key1", "staff", 1
	middle.DeviceKey, middle.SSID, middle.APID = "key2", "staff", 1
	for _, tc := range []struct {
		name   string
		device string
		apID   int
		bounce bool
	}{
		{"same", "key1", 1, true},
		{"new AP", "key1", 2, false},
		{"new controller", "new", 1, false},
	} {
		last := start
		last.At, last.DeviceKey, last.APID = start.At.Add(2*time.Minute), tc.device, tc.apID
		p := roam.DefaultParams()
		p.Burst, p.BurstAPs = 2, 2
		got := p.Analyze([]roam.Observation{start, middle, last})
		if len(got.Events) != 2 || (got.PingPong != nil) != tc.bounce {
			t.Errorf("%s: moves=%d ping-pong=%+v", tc.name, len(got.Events), got.PingPong)
		}
	}
}

func TestUnknownStationOrTimeCannotEstablishMoves(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	first, next := sight(0, "ac1", "A", 1, 30, 0), sight(1, "ac1", "B", 1, 30, 0)
	for _, tc := range []struct {
		name   string
		change func(*roam.Observation)
	}{
		{"missing MAC", func(o *roam.Observation) { o.MAC = [6]byte{} }},
		{"missing time", func(o *roam.Observation) {
			if o.AP == "A" {
				o.At = time.Time{}
			}
			o.Start = true
		}},
	} {
		a, b := first, next
		tc.change(&a)
		tc.change(&b)
		if tr := p.Analyze([]roam.Observation{a, b}); len(tr.Events) > 0 || !tr.Insufficient {
			t.Errorf("%s: %+v", tc.name, tr)
		}
	}
}

func TestSimultaneousConflictingSamplesBreakContinuity(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	a, b := sight(0, "ac1", "A", 1, 30, time.Hour), sight(1, "ac1", "B", 1, 30, time.Hour)
	b.Radio = 1
	for _, tc := range []struct {
		name   string
		change func(*roam.Observation)
	}{
		{"radio", func(o *roam.Observation) { o.Radio = 2 }},
		{"partial", func(o *roam.Observation) { o.Incomplete = true }},
		{"time basis", func(o *roam.Observation) { o.Start = true }},
	} {
		c := b
		tc.change(&c)
		for _, obs := range [][]roam.Observation{{a, b, c}, {a, c, b}} {
			if tr := p.Analyze(obs); !tr.Insufficient || len(tr.Events) > 0 {
				t.Errorf("%s: %+v", tc.name, tr)
			}
		}
	}
}
