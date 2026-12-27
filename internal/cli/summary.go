package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func (a *app) summaryCommand() *cobra.Command {
	return &cobra.Command{
		Use: "summary", Short: shortSummary, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ix, err := a.index(cmd.Context())
			if err != nil {
				return err
			}
			rows := summaries(ix)
			if a.partialRead == nil && len(rows) < len(a.fresh.Controllers) {
				a.partialRead = fmt.Errorf("控制器概览只覆盖所选 %d 台中的 %d 台", len(a.fresh.Controllers), len(rows))
			}
			ssids := ssidStats(ix)
			if a.json {
				return a.emitJSON(map[string]any{"controllers": rows, "ssids": ssids})
			}
			t := newTable(headSummary...)
			for _, r := range rows {
				t.add(r.Controller.Label(), dash(r.Controller.Version), fmt.Sprintf("%d/%d", r.Capacity.Connected, r.Capacity.Total),
					licenseCell(r.Capacity), fmt.Sprint(r.Clients),
					fmt.Sprint(r.Dot1X), fmt.Sprint(r.MAC), fmt.Sprint(r.RecentConflicts), r.coverageText())
			}
			if err := t.render(a.env.Stdout); err != nil {
				return err
			}
			a.printf(msgSSIDTitle)
			s := newTable(headSSID...)
			for _, r := range ssids {
				mean, weak := r.signalText()
				s.add(r.SSID, fmt.Sprint(r.Clients), fmt.Sprint(r.Band24), fmt.Sprint(r.Band5), fmt.Sprint(r.Band6),
					r.accessText(), fmt.Sprint(r.RSSISamples), mean, weak)
			}
			return s.render(a.env.Stdout)
		},
	}
}

func licenseCell(capacity wireless.APCapacity) string {
	if capacity.Licenses <= 0 {
		return "-"
	}
	if capacity.LicensesRemainingUnknown {
		return fmt.Sprintf("-/%d", capacity.Licenses)
	}
	return fmt.Sprintf("%d/%d", capacity.LicensesRemaining, capacity.Licenses)
}

// controllerSummary is one row of the fleet overview.
type controllerSummary struct {
	Controller      wireless.Controller `json:"controller"`
	Capacity        wireless.APCapacity `json:"capacity"`
	Clients         int                 `json:"clients"`
	Dot1X           int                 `json:"dot1x_sessions"`
	MAC             int                 `json:"mac_sessions"`
	RecentConflicts int                 `json:"recent_conflicts"`
	Coverage        evidence.Coverage   `json:"coverage"`
}

func (s controllerSummary) coverageText() string {
	var partial []string
	for _, d := range wireless.Dimensions() {
		if st := s.Coverage.Status(d); st != evidence.StatusComplete {
			partial = append(partial, string(d)+"="+statusWords[string(st)])
		}
	}
	if len(partial) == 0 {
		return statusWords[string(evidence.StatusComplete)]
	}
	return strings.Join(partial, " ")
}

func summaries(ix *wireless.Index) []controllerSummary {
	var out []controllerSummary
	for _, s := range ix.Snapshots() {
		at := s.ConflictTime()
		since := at.AddDate(0, 0, -7)
		recent := 0
		for _, c := range s.Conflicts.Facts {
			if !c.At.IsZero() && !c.At.Before(since) && !c.At.After(at) {
				recent++
			}
		}
		out = append(out, controllerSummary{
			Controller: s.Controller, Capacity: s.Capacity, Clients: len(s.Clients.Facts),
			Dot1X: len(s.Dot1X.Facts), MAC: len(s.MAC.Facts), RecentConflicts: recent, Coverage: s.Coverage(),
		})
	}
	return out
}

// ssidSummary is the fleet-wide picture of one SSID.
type ssidSummary struct {
	SSID        string                        `json:"ssid"`
	Clients     int                           `json:"clients"`
	Band24      int                           `json:"band_24"`
	Band5       int                           `json:"band_5"`
	Band6       int                           `json:"band_6"`
	RSSISamples int                           `json:"rssi_samples"`
	Access      map[wireless.AccessMethod]int `json:"access"`
	MeanRSSI    float64                       `json:"mean_rssi"`
	WeakPercent float64                       `json:"weak_percent"`
}

func (s ssidSummary) signalText() (mean, weak string) {
	if s.RSSISamples == 0 {
		return "-", "-"
	}
	return fmt.Sprintf("%.0f", s.MeanRSSI), fmt.Sprintf("%.0f%%", s.WeakPercent)
}

func (s ssidSummary) accessText() string {
	keys := make([]wireless.AccessMethod, 0, len(s.Access))
	for k := range s.Access {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b wireless.AccessMethod) int {
		return cmp.Or(cmp.Compare(s.Access[b], s.Access[a]), cmp.Compare(a, b))
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s:%d", dash(k.String()), s.Access[k])
	}
	return strings.Join(parts, " ")
}

// weakRSSI is the RSSI below which the overview counts a client as weak.
const weakRSSI = 20

func ssidStats(ix *wireless.Index) []ssidSummary {
	byName := map[string]*ssidSummary{}
	sums := map[string]int{}
	weak := map[string]int{}
	for v := range ix.Clients() {
		c := v.Client
		s, ok := byName[c.SSID]
		if !ok {
			s = &ssidSummary{SSID: c.SSID, Access: map[wireless.AccessMethod]int{}}
			byName[c.SSID] = s
		}
		s.Clients++
		switch v.Band() {
		case wireless.Band2G4:
			s.Band24++
		case wireless.Band5G:
			s.Band5++
		case wireless.Band6G:
			s.Band6++
		case wireless.BandUnset:
		}
		s.Access[v.Access]++
		if c.RSSI <= 0 {
			continue
		}
		s.RSSISamples++
		sums[c.SSID] += c.RSSI
		if c.RSSI < weakRSSI {
			weak[c.SSID]++
		}
	}
	out := make([]ssidSummary, 0, len(byName))
	for name, s := range byName {
		if s.RSSISamples > 0 {
			s.MeanRSSI = float64(sums[name]) / float64(s.RSSISamples)
			s.WeakPercent = float64(weak[name]) * 100 / float64(s.RSSISamples)
		}
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b ssidSummary) int {
		return cmp.Or(cmp.Compare(b.Clients, a.Clients), cmp.Compare(a.SSID, b.SSID))
	})
	return out
}

// healthReport is one controller's assessment.
type healthReport = health.ControllerReport

// A rule may both run and have incomplete coverage. A rule skipped
// solely for insufficient optional roaming history is exempt, including
// the first sweep before there is a track to compare.
func ruleCounts(reports []healthReport) (int, []string) {
	ran := 0
	var gaps []string
	for _, r := range reports {
		for _, o := range r.Assessment.Rules {
			switch o.State {
			case assess.RuleRan:
				ran++
				if len(o.Missing) == 0 {
					continue
				}
			case assess.RuleSkipped:
				if slices.Equal(o.Missing, []evidence.Dimension{health.DimensionRoaming}) {
					continue
				}
			case assess.RuleFailed:
			case assess.RuleDisabled:
				continue
			}
			gaps = append(gaps, r.Controller.Name+":"+string(o.Rule))
		}
	}
	return ran, gaps
}

func actualText(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}
