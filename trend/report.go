// Package trend compares wireless capacity and experience in two adjacent
// windows of historical observations. It performs no acquisition or I/O.
package trend

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
)

// GroupBy selects the aggregation key. AP names are local to a controller.
type GroupBy string

// Supported historical grouping dimensions.
const (
	BySite GroupBy = "site"
	BySSID GroupBy = "ssid"
	ByAP   GroupBy = "ap"
)

// SiteMapping overrides the recorded site for one controller and AP group.
type SiteMapping struct {
	Controller string `yaml:"controller" json:"controller"`
	APGroup    string `yaml:"ap_group" json:"ap_group"`
	Site       string `yaml:"site" json:"site"`
}

type location struct{ controller, group string }

// Sites maps AP groups to sites. An absent entry uses the collection-time site.
type Sites struct{ names map[location]string }

// NewSites validates mappings before reading any observations.
func NewSites(entries []SiteMapping) (Sites, error) {
	s := Sites{names: map[location]string{}}
	for _, m := range entries {
		key := location{strings.TrimSpace(m.Controller), strings.TrimSpace(m.APGroup)}
		name := strings.TrimSpace(m.Site)
		if key.controller == "" || key.group == "" || name == "" {
			return Sites{}, errors.New("trend: controller, ap_group and site are required")
		}
		if prev := s.names[key]; prev != "" && prev != name {
			return Sites{}, fmt.Errorf("trend: conflicting sites for %q / %q", key.controller, key.group)
		}
		s.names[key] = name
	}
	return s, nil
}

// Options describes [End-Window,End) and its immediately preceding baseline.
type Options struct {
	End     time.Time
	Window  time.Duration
	GroupBy GroupBy
	Top     int
	Sites   Sites
	Quality quality.Profile
	Roaming roam.Params
}

// Report retains both sample provenance and the untruncated group count.
type Report struct {
	GroupBy    GroupBy  `json:"group_by"`
	Current    Coverage `json:"current"`
	Previous   Coverage `json:"previous"`
	Total      int      `json:"total"`
	Groups     []Group  `json:"groups"`
	Incomplete bool     `json:"incomplete"`
}

// Coverage counts independently sampled controllers and collection batches.
type Coverage struct {
	Start              time.Time `json:"start"`
	End                time.Time `json:"end"`
	First              time.Time `json:"first,omitzero"`
	Last               time.Time `json:"last,omitzero"`
	Collections        []string  `json:"collections"`
	Controllers        []string  `json:"controllers"`
	MissingControllers []string  `json:"missing_controllers,omitempty"`
	ClientSamples      int       `json:"client_samples"`
	APSamples          int       `json:"ap_samples"`
	Skipped            int       `json:"skipped"`
	Reasons            []string  `json:"reasons,omitempty"`
}

// Group compares one key. Empty names are an explicit unknown bucket.
type Group struct {
	Name       string   `json:"name"`
	Controller string   `json:"controller,omitempty"`
	Unknown    bool     `json:"unknown,omitempty"`
	Current    Metrics  `json:"current"`
	Previous   Metrics  `json:"previous"`
	Change     Delta    `json:"change"`
	Hourly     []Bucket `json:"hourly"`
}

// Bucket describes one non-empty hour aligned with its comparison window.
type Bucket struct {
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	Metrics Metrics   `json:"metrics"`
}

// Metrics counts observations, not unique users. Nil rates mean no denominator.
type Metrics struct {
	Samples          int      `json:"samples"`
	Stations         int      `json:"stations"`
	Peak             *int     `json:"peak"`
	P95              *int     `json:"p95"`
	RSSISamples      int      `json:"rssi_samples"`
	Weak             int      `json:"weak"`
	WeakPercent      *float64 `json:"weak_percent"`
	Scored           int      `json:"scored"`
	MeanQuality      *float64 `json:"mean_quality"`
	P10              *int     `json:"p10"`
	Poor             int      `json:"fair_or_poor"`
	PoorPercent      *float64 `json:"fair_or_poor_percent"`
	Measured         int      `json:"measured_radios"`
	Busy             int      `json:"busy_radios"`
	BusyPercent      *float64 `json:"busy_percent"`
	LoadSamples      int      `json:"load_samples"`
	Congested        int      `json:"congested_radios"`
	CongestedPercent *float64 `json:"congested_percent"`
	StationHours     float64  `json:"station_hours"`
	Roams            int      `json:"roams"`
	InterAC          int      `json:"inter_ac"`
	Reassociations   int      `json:"reassociations"`
	PingPong         int      `json:"ping_pong"`
	RoamRate         *float64 `json:"roams_per_100_station_hours"`
	Reasons          []string `json:"reasons,omitempty"`
}

// Delta reports absolute changes. Percentages differ in percentage points.
type Delta struct {
	Peak        *int     `json:"peak"`
	P95         *int     `json:"p95"`
	MeanQuality *float64 `json:"mean_quality"`
	P10         *int     `json:"p10"`
	Weak        *float64 `json:"weak_pp"`
	Poor        *float64 `json:"fair_or_poor_pp"`
	Busy        *float64 `json:"busy_pp"`
	Congested   *float64 `json:"congested_pp"`
	RoamRate    *float64 `json:"roams_per_100_station_hours"`
}

// ResultStatus preserves incomplete evidence in structured output.
func (r Report) ResultStatus() string {
	if r.Total == 0 {
		return "unknown"
	}
	if r.Incomplete {
		return "partial"
	}
	return "ok"
}

func difference[T int | float64](a, b *T) *T {
	if a == nil || b == nil {
		return nil
	}
	v := *a - *b
	return &v
}

func change(a, b Metrics) Delta {
	return Delta{Peak: difference(a.Peak, b.Peak), P95: difference(a.P95, b.P95),
		MeanQuality: difference(a.MeanQuality, b.MeanQuality), P10: difference(a.P10, b.P10),
		Weak: difference(a.WeakPercent, b.WeakPercent), Poor: difference(a.PoorPercent, b.PoorPercent),
		Busy: difference(a.BusyPercent, b.BusyPercent), Congested: difference(a.CongestedPercent, b.CongestedPercent),
		RoamRate: difference(a.RoamRate, b.RoamRate)}
}

func rank(groups []Group) {
	// Rank worsening weak coverage first, then current load. A missing
	// baseline never supplies a fictitious zero change.
	slices.SortFunc(groups, func(a, b Group) int {
		if a.Change.Weak != nil && b.Change.Weak != nil {
			if x := cmp.Compare(*b.Change.Weak, *a.Change.Weak); x != 0 {
				return x
			}
		} else if a.Change.Weak != nil {
			return -1
		} else if b.Change.Weak != nil {
			return 1
		}
		return cmp.Or(cmp.Compare(b.Current.Stations, a.Current.Stations), cmp.Compare(a.Controller, b.Controller), cmp.Compare(a.Name, b.Name))
	})
}
