package health_test

import (
	"testing"
	"time"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func TestAPHistoryNeedsComparableSamples(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		states string
		step   time.Duration
		want   health.APHistoryClass
	}{
		{"I", time.Hour, health.APUnverified},
		{"RI", time.Hour, health.APRecentlyIdle},
		{"RII", time.Hour, health.APRecentlyIdle},
		{"RI", 25 * time.Hour, health.APUnverified},
		{"III", 11 * time.Hour, health.APUnverified},
		{"III", 12 * time.Hour, health.APPersistentIdle},
		{"III", 25 * time.Hour, health.APUnverified},
		{"III", 0, health.APUnverified},
		{"IRI", time.Hour, health.APFlapping},
		{"IR", time.Hour, health.APRecovered},
		{"IR", 25 * time.Hour, health.APUnverified},
		{"I?R", time.Hour, health.APUnverified},
		{"IR", -time.Hour, health.APUnverified},
	} {
		var got health.APHistory
		for i, s := range tc.states {
			state := map[rune]wireless.APState{'R': wireless.APRun, 'I': wireless.APIdle}[s]
			got.Observe(at.Add(time.Duration(i)*tc.step), state)
		}
		if got.Class != tc.want {
			t.Errorf("%s step %s: %+v, want %q", tc.states, tc.step, got, tc.want)
		}
	}
}
