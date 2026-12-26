package roam_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

func TestAnalyzeStream(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	var samples []roam.Observation
	for i, ap := range []string{"one", "one", "two", "one", "one"} {
		a := sight(i, "ac1", ap, 36, 22, 0)
		b := sight(i, "ac2", "other", 40, 32, 0)
		b.MAC = wireless.MAC{2, 0, 0, 0, 0, 2}
		samples = append(samples, a, b)
	}
	for _, unordered := range []bool{false, true} {
		input := slices.Clone(samples)
		wantPasses := 1
		if unordered {
			input[2], input[6] = input[6], input[2]
			wantPasses = 2
		}
		passes := 0
		got, err := p.AnalyzeStream(t.Context(), func(_ context.Context, visit func(roam.Observation)) error {
			passes++
			for _, o := range input {
				visit(o)
			}
			return nil
		})
		if err != nil || passes != wantPasses || !reflect.DeepEqual(got, p.Tracks(samples)) || len(got) != 2 || got[0].PingPong == nil || got[0].PingPong.Bounces != 1 {
			t.Fatalf("unordered=%t passes=%d got=%+v err=%v", unordered, passes, got, err)
		}
	}
}

func TestStreamUpperMedian(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	for _, tc := range []struct {
		minutes []int
		sparse  bool
	}{
		{[]int{0}, false},
		{[]int{0, 1, 11}, false},
		{[]int{0, 1, 12}, true},
		{[]int{0, 1, 12, 13}, false},
		{[]int{0, 1, 12, 30}, true},
	} {
		var obs []roam.Observation
		for _, n := range tc.minutes {
			obs = append(obs, sight(n, "ac1", "one", 1, 30, time.Hour))
		}
		if got := p.Analyze(obs); got.Insufficient != tc.sparse {
			t.Errorf("minutes=%v got %+v", tc.minutes, got)
		}
	}
}

func TestStreamRejectsUnstableInput(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for _, mode := range []string{"changed", "read", "cancel"} {
		passes := 0
		got, err := p.AnalyzeStream(ctx, func(_ context.Context, visit func(roam.Observation)) error {
			passes++
			visit(sight(2, "ac1", "one", 1, 25, time.Hour))
			if passes == 1 {
				visit(sight(1, "ac1", "two", 1, 25, time.Hour))
			}
			switch mode {
			case "read":
				return errors.New("interrupted read")
			case "cancel":
				cancel()
			}
			return nil
		})
		if err == nil || got != nil || mode == "cancel" && !errors.Is(err, context.Canceled) {
			t.Fatal(mode, got, err)
		}
	}
}

// BenchmarkStationDay measures the fold only, excluding JSON and storage.
func BenchmarkStationDay(b *testing.B) {
	p := roam.DefaultParams()
	scan := func(ctx context.Context, visit func(roam.Observation)) error {
		for n := range 720 {
			at := t0.Add(time.Duration(n) * 2 * time.Minute)
			for i := range 2000 {
				visit(roam.Observation{MAC: wireless.MAC{2, 0, 0, 0, byte(i >> 8), byte(i)}, Host: "198.51.100.1", AP: "one", At: at})
			}
		}
		return ctx.Err()
	}
	b.ReportAllocs()
	for b.Loop() {
		tracks, err := p.AnalyzeStream(b.Context(), scan)
		if err != nil || len(tracks) != 2000 || tracks[0].Sightings != 720 || len(tracks[0].Events) != 0 {
			b.Fatal(len(tracks), err)
		}
	}
}
