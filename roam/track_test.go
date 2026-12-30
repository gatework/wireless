package roam_test

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

func TestParams_MirroredTransition(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	for _, tc := range []struct {
		name, ap      string
		before, after string
		want          roam.EventKind
	}{
		{name: "unpaired", ap: "A", want: roam.EventInterAC},
		{name: "paired origin", ap: "A", before: "ac2"},
		{name: "paired destination", ap: "A", after: "ac1"},
		{name: "paired both", ap: "A", before: "ac2", after: "ac1"},
		{name: "different AP", ap: "B", before: "ac2", after: "ac1", want: roam.EventInterAC},
		{name: "unrelated origin", ap: "A", after: "ac3", want: roam.EventInterAC},
		{name: "unrelated destination", ap: "A", before: "ac3", want: roam.EventInterAC},
		{name: "conflicting peer", ap: "A", before: "ac2", after: "ac3", want: roam.EventInterAC},
		{name: "different serial", ap: "A", before: "ac2", after: "ac1", want: roam.EventInterAC},
		{name: "different MAC", ap: "A", before: "ac2", want: roam.EventInterAC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := sight(0, "ac1", "A", 36, 20, time.Hour)
			b := sight(1, "ac2", tc.ap, 36, 20, time.Hour)
			a.APID, b.APID = 1, 9
			a.Tunnel.PeerHost, b.Tunnel.PeerHost = tc.before, tc.after
			switch tc.name {
			case "different serial":
				a.Tunnel.Serial, b.Tunnel.Serial = "LAB-1", "LAB-2"
			case "different MAC":
				a.Tunnel.MAC, b.Tunnel.MAC = wireless.MAC{2, 1}, wireless.MAC{2, 2}
			}
			got, ok := p.Transition(a, b)
			if ok != (tc.want != "") || got.Kind != tc.want {
				t.Errorf("transition = %q (%t), want %q", got.Kind, ok, tc.want)
			}
		})
	}
}

func TestObservationTunnelIsTransient(t *testing.T) {
	t.Parallel()
	o := sight(0, "ac1", "A", 36, 20, time.Hour)
	o.Tunnel = roam.TunnelEvidence{PeerHost: "ac2", Serial: "LAB-1", MAC: wireless.MAC{2, 1}}
	data, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	var got roam.Observation
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Host != o.Host || got.Tunnel != (roam.TunnelEvidence{}) {
		t.Fatalf("unexpected persisted observation %+v", got)
	}
}

func TestParams_ClosesPingPong(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	for _, tc := range []struct {
		name string
		path string
		want bool
	}{
		{"no movement", "A", false},
		{"one move", "AB", false},
		{"direct return", "ABA", true},
		{"earlier return only", "ABACBAC", false},
		{"burst", "ABCABCA", true},
		{"fourth AP", "ABCABCD", false},
		{"expired fourth AP", "DABCABCA", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			obs := make([]roam.Observation, len(tc.path))
			for i, ap := range tc.path {
				obs[i] = sight(i, "ac1", string(ap), 36, 20, time.Hour)
			}
			moves := p.Analyze(obs).Events
			original := slices.Clone(moves)
			if got := p.ClosesPingPong(moves); got != tc.want || !slices.Equal(original, moves) {
				t.Errorf("closes ping-pong = %t, want %t for %q", got, tc.want, tc.path)
			}
		})
	}
}

func TestClosesPingPongRejectsInconsistentMoves(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	valid := p.Analyze([]roam.Observation{
		sight(0, "ac1", "A", 36, 20, time.Hour),
		sight(1, "ac1", "B", 36, 20, time.Hour),
		sight(2, "ac1", "A", 36, 20, time.Hour),
	}).Events
	for _, tc := range []struct {
		name string
		edit func([]roam.Event)
	}{
		{"reversed", slices.Reverse[[]roam.Event]},
		{"invalid time", func(m []roam.Event) { m[1].At = m[0].At }},
		{"reassociation", func(m []roam.Event) { m[0].Kind = roam.EventReassoc }},
		{"other station", func(m []roam.Event) {
			m[1].From.MAC[5]++
			m[1].To.MAC = m[1].From.MAC
		}},
		{"disjoint APs", func(m []roam.Event) { m[1].From.AP = "C" }},
		{"simultaneous conflict", func(m []roam.Event) { m[1].From.Online = time.Second }},
		{"incomplete", func(m []roam.Event) { m[0].From.Incomplete = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			moves := slices.Clone(valid)
			tc.edit(moves)
			if p.ClosesPingPong(moves) {
				t.Errorf("unexpected return for %s", tc.name)
			}
		})
	}
}

func TestReturnAfterStationaryPollWithoutAPID(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	obs := []roam.Observation{
		sight(0, "ac1", "A", 36, 20, time.Hour),
		sight(1, "ac1", "B", 36, 20, time.Hour),
		sight(2, "ac1", "B", 36, 20, time.Hour),
		sight(3, "ac1", "A", 36, 20, time.Hour),
	}
	obs[0].APID, obs[1].APID, obs[3].APID = 1, 2, 1
	track := p.Analyze(obs)
	if track.PingPong == nil || !p.ClosesPingPong(track.Events) {
		t.Fatalf("lost a return despite compatible intermediate polls: %+v", track)
	}
}
