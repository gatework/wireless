package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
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
			totals := ix.Tunnels().Totals()
			if a.json {
				return a.emitJSON(map[string]any{"controllers": rows, "ssids": ssids, "tunnels": totals})
			}
			a.summarizeFleet(ix, totals, len(rows), len(ssids))
			if err := a.controllerTable(rows); err != nil {
				return err
			}
			return a.ssidTable(ssids)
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

// Keep the station's channel evidence when an older or inactive AP cannot
// substantiate the serving band. Do not change the original lookup result.
func associationBand(v *wireless.ClientView) wireless.Band {
	if v.APVerified {
		return v.Band()
	}
	return v.Client.Band()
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
		switch associationBand(&v) {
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

func (a *app) controllerTable(rows []controllerSummary) error {
	t := newTable(headSummary...)
	for _, r := range rows {
		t.add(r.Controller.Label(), dash(r.Controller.Version), fmt.Sprintf("%d/%d", r.Capacity.Connected, r.Capacity.Total),
			licenseCell(r.Capacity), fmt.Sprint(r.Clients),
			fmt.Sprint(r.Dot1X), fmt.Sprint(r.MAC), fmt.Sprint(r.RecentConflicts), r.coverageText())
	}
	return a.list(t)
}

func (a *app) ssidTable(ssids []ssidSummary) error {
	a.printf(msgSSIDTitle)
	t := newTable(headSSID...)
	for _, r := range ssids {
		mean, weak := r.signalText()
		t.add(r.SSID, fmt.Sprint(r.Clients), fmt.Sprint(r.Band24), fmt.Sprint(r.Band5), fmt.Sprint(r.Band6),
			r.accessText(), fmt.Sprint(r.RSSISamples), mean, weak)
	}
	return a.list(t)
}

// Count observations before and after reconciliation independently. A
// multi-associated MAC remains one identifier, never an estimate of people.
func (a *app) summarizeFleet(ix *wireless.Index, totals wireless.TunnelTotals, controllers, ssids int) {
	idle, unknown := 0, 0
	for row := range ix.AccessPoints() {
		switch row.AP.State {
		case wireless.APIdle:
			idle++
		case wireless.APRun:
		default:
			unknown++
		}
	}
	known := totals.RunningAPs + idle
	ratio := "-"
	if known > 0 {
		ratio = fmt.Sprintf("%.1f%%", 100*float64(totals.RunningAPs)/float64(known))
	}
	seen := make(map[wireless.MAC]bool, totals.Associations)
	multi, invalid := 0, 0
	for row := range ix.Associations() {
		m := row.Client.MAC
		if m.IsZero() || !m.Unicast() {
			invalid++
			continue
		}
		repeated, ok := seen[m]
		if ok && !repeated {
			multi++
		}
		seen[m] = ok
	}
	a.printf(msgSummaryFleet, controllers, len(a.fresh.Controllers), ssids)
	a.printf(msgSummaryAP, totals.APs, totals.RunningAPs, idle, unknown, ratio)
	a.printf(msgSummaryMAC, totals.Associations, len(seen), multi, invalid)
	a.printf(msgTunnels, totals.APRows, totals.RunningRows, totals.ClientRows,
		totals.BackupReplicas, totals.IdleReplicas, totals.ClientReplicas, totals.UnpairedBackups)
	a.observationSummary(ix)
	if multi > 0 || totals.UnpairedBackups > 0 {
		a.printf(msgCountingHint)
	}
	a.printf(msgHealthStep, a.nextCommand("health"))
	a.printf(msgControllerRows)
}
