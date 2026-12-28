package inspect

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

func TestRadioComparisons(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, mode   string
		auto         bool
		up           *bool
		channel      *int
		want, reason string
	}{
		{"auto", "", true, new(true), new(44), "not_applicable", "automatic"},
		{"radar", "avoid radar", false, new(true), new(44), "not_applicable", "radar_avoidance"},
		{"temporary", "auto", false, new(true), new(44), "unknown", "channel_mode_unverified"},
		{"down", "", false, new(false), new(44), "unknown", "measurement_unverified"},
		{"admin only", "", false, nil, new(36), "unknown", "measurement_unverified"},
		{"absent", "", false, new(true), nil, "unknown", "measurement_unverified"},
		{"fixed", "", false, new(true), new(36), "match", ""},
		{"different", "", false, new(true), new(44), "mismatch", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			row := CheckedRadio{Observed: Radio{Up: tc.up, Channel: tc.channel}}
			row.Configured.Policy = wireless.RadioPolicy{Enabled: new(true), Channel: 36, ChannelAuto: tc.auto}
			row.compare(tc.mode)
			if row.Checks[0].Verdict != "unknown" || row.Checks[1].Verdict != tc.want || row.Checks[1].Reason != tc.reason || row.Checks[2].Verdict != "not_applicable" {
				t.Fatal(row.Checks)
			}
		})
	}
}

func TestRadioRuntimeUnavailable(t *testing.T) {
	t.Parallel()
	s := &sweep{key: "ac"}
	for _, adminOnly := range []bool{true, false} {
		rd := wireless.Radio{ID: 1, Up: true, AdministrativeOnly: adminOnly, Usage: 98, NoiseFloor: -80}
		row := radioRow(s, "ap", adminOnly, rd)
		if row.Up != nil || row.Usage != nil || row.Noise != nil {
			t.Fatal(row)
		}
	}
}

func TestServiceEvidencePairwise(t *testing.T) {
	t.Parallel()
	const bss = wireless.DimensionBSS
	s := &sweep{snapshot: &wireless.Snapshot{}, refs: map[evidence.Dimension]ObservationRef{}}
	s.snapshot.Configuration.Facts = []wireless.Configuration{{}}
	s.snapshot.AccessPoints.Facts = []wireless.AccessPoint{{Name: "ap1"}}
	at := time.Date(2026, 2, 1, 14, 0, 0, 0, time.UTC)
	for d, offset := range map[evidence.Dimension]int{bss: 0, configDim: 20, aps: -20} {
		s.refs[d] = ObservationRef{ID: string(d), ObservedAt: at.Add(time.Duration(offset) * time.Minute), Status: evidence.StatusComplete}
	}
	var page Page[CheckedService]
	snap, dims := s.serviceEvidence(&page)
	if len(dims) != 2 || dims[1] != configDim || len(page.Gaps) != 1 || page.Gaps[0] != "observation_time_mismatch" || len(snap.AccessPoints.Facts) != 0 || len(s.snapshot.AccessPoints.Facts) != 1 {
		t.Fatal(page, dims)
	}
}
