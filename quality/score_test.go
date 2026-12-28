package quality_test

import (
	"testing"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
)

func TestCurve_Score(t *testing.T) {
	t.Parallel()
	c := quality.Curve{{10, 0}, {20, 50}, {40, 100}}
	tests := map[float64]float64{0: 0, 10: 0, 15: 25, 20: 50, 30: 75, 40: 100, 99: 100}
	for in, want := range tests {
		if got := c.Score(in); got != want {
			t.Errorf("Score(%v) = %v, want %v", in, got, want)
		}
	}
	if (quality.Curve{{1, 0}}).Validate() == nil || (quality.Curve{{2, 0}, {1, 9}}).Validate() == nil {
		t.Error("invalid curves accepted")
	}
}

func TestProfile_Assess(t *testing.T) {
	t.Parallel()
	p := quality.DefaultProfile()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	good := quality.Input{RSSI: 42, Rate: 286, MaxRate: 286.8, Mode: "802.11ax", Streams: 2, Usage: 10, UsageKnown: true, NoiseFloor: -95, Clients: 5}
	tests := []struct {
		name  string
		edit  func(*quality.Input)
		grade quality.Grade
		cause quality.Cause
	}{
		{"excellent", func(*quality.Input) {}, quality.GradeExcellent, quality.CauseNone},
		{"weak signal dominates", func(in *quality.Input) { in.RSSI = 12 }, quality.GradePoor, quality.CauseWeakSignal},
		{"busy with many clients is congestion", func(in *quality.Input) { in.Usage, in.Clients = 92, 45 }, quality.GradeFair, quality.CauseCongestion},
		{"busy with few clients is interference", func(in *quality.Input) { in.Usage = 92 }, quality.GradeFair, quality.CauseInterference},
		{"noisy", func(in *quality.Input) { in.NoiseFloor = -72 }, quality.GradeFair, quality.CauseNoise},
		{"slightly noisy", func(in *quality.Input) { in.NoiseFloor = -84 }, quality.GradeExcellent, quality.CauseNone},
		{"marginal signal caps the grade", func(in *quality.Input) { in.RSSI = 22 }, quality.GradeGood, quality.CauseNone},
		{"legacy client", func(in *quality.Input) { in.Mode, in.Rate, in.MaxRate = "802.11g", 2, 54 }, quality.GradeFair, quality.CauseLegacyClient},
		{"power save", func(in *quality.Input) { in.Rate, in.PowerSave = 6, true }, quality.GradeFair, quality.CausePowerSave},
		{"unexplained low rate", func(in *quality.Input) { in.Rate = 6 }, quality.GradeFair, quality.CauseLowRate},
		{"unknown signal is not scored", func(in *quality.Input) { in.RSSI = 0 }, quality.GradeUnknown, quality.CauseNone},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := good
			tc.edit(&in)
			s := p.Assess(in)
			if s.Grade != tc.grade || s.Cause != tc.cause {
				t.Errorf("score %+v, want grade %s cause %q", s, tc.grade, tc.cause)
			}
			if total, grade, cause := p.Classify(in); total != s.Total || grade != s.Grade || cause != s.Cause {
				t.Errorf("classification = %v %v, detailed score = %+v", grade, cause, s)
			}
			if total, grade := p.Rating(in); total != s.Total || grade != s.Grade {
				t.Errorf("rating = %d %v, detailed score = %+v", total, grade, s)
			}
		})
	}
}

func TestRatingUsesProfileCalibration(t *testing.T) {
	t.Parallel()
	p := quality.DefaultProfile()
	p.Signal = quality.Curve{{0, 0}, {100, 100}}
	p.Weights[quality.FactorSignal] = 0.75
	p.Weights[quality.FactorAirtime] = 0.25
	p.Slack[quality.FactorSignal] = 8
	p.Fair, p.Good, p.Excellent = 35, 55, 75
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		in    quality.Input
		want  int
		grade quality.Grade
	}{
		{"unknown", quality.Input{UsageKnown: true}, 0, quality.GradeUnknown},
		{"below fair", quality.Input{RSSI: 34}, 34, quality.GradePoor},
		{"fair", quality.Input{RSSI: 35}, 35, quality.GradeFair},
		{"good", quality.Input{RSSI: 55}, 55, quality.GradeGood},
		{"excellent", quality.Input{RSSI: 75}, 75, quality.GradeExcellent},
		{"signal cap", quality.Input{RSSI: 35, UsageKnown: true}, 43, quality.GradeFair},
		{"weighted half point", quality.Input{RSSI: 70, UsageKnown: true}, 78, quality.GradeExcellent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			total, grade := p.Rating(tc.in)
			score := p.Assess(tc.in)
			if total != tc.want || grade != tc.grade || total != score.Total || grade != score.Grade {
				t.Fatalf("rating = %d %v, detailed score = %+v", total, grade, score)
			}
		})
	}
}

func TestMaxRate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		mode, bw string
		nss      int
		want     float64
	}{
		{"802.11ax", "20MHz", 1, 143.4},
		{"802.11ax", "80MHz", 2, 1201},
		{"802.11gax", "20MHz", 2, 286.8},
		{"802.11ac", "80MHz", 1, 433.3},
		{"802.11an", "40MHz", 1, 150},
		{"802.11g", "", 1, 54},
		{"unknown", "", 1, 0},
	}
	for _, tc := range tests {
		if got := quality.MaxRate(tc.mode, tc.bw, tc.nss); got != tc.want {
			t.Errorf("MaxRate(%s,%s,%d) = %v, want %v", tc.mode, tc.bw, tc.nss, got, tc.want)
		}
	}
}

func TestInputOfRejectsRetainedAPReadings(t *testing.T) {
	t.Parallel()
	v := &wireless.ClientView{
		Client: &wireless.Client{RSSI: 36, RxRate: 54},
		AP:     &wireless.AccessPoint{State: wireless.APRun},
		Radio:  &wireless.Radio{Up: true, Usage: 99, NoiseFloor: -95},
	}
	if in := quality.InputOf(v); !in.UsageKnown || in.NoiseFloor != -95 {
		t.Fatalf("running AP: %+v", in)
	}
	for _, state := range []wireless.APState{wireless.APIdle, ""} {
		v.AP.State = state
		if in := quality.InputOf(v); in.UsageKnown || in.NoiseFloor != 0 || in.RSSI != 36 || in.Rate != 54 {
			t.Fatalf("AP state %q: %+v", state, in)
		}
	}
}
