package cli

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
)

func (a *app) rfCommand() *cobra.Command {
	var band string
	var top int
	cmd := &cobra.Command{
		Use: "rf", Short: shortRF, Args: cobra.NoArgs,
		Example: "  wireless rf\n  wireless rf --band 5g --select site=hq --top 30",
		RunE: func(cmd *cobra.Command, _ []string) error {
			want, err := parseBand(band)
			if err != nil {
				return err
			}
			ix, err := a.index(cmd.Context(), wireless.RadioDimensions()...)
			if err != nil {
				return err
			}
			cfg, err := a.config(cmd.Context())
			if err != nil {
				return err
			}
			clientGaps, policyGaps := rfClockGaps(ix)
			channels, coverage := channelPlan(ix, want)
			if (clientGaps+policyGaps > 0 || coverage.conflict) && a.partialRead == nil {
				a.partialRead = errIncomplete
			}
			report := rfReport{
				Channels: channels,
				APs:      apQuality(ix, cfg.Models.Quality),
				Policies: policyIssues(ix),
			}
			if a.json {
				if cmd.Flags().Changed("top") {
					report.APs = report.APs[:min(top, len(report.APs))]
					report.Policies = report.Policies[:min(top, len(report.Policies))]
				}
				return a.emitJSON(report)
			}
			a.observationSummary(ix)
			if clientGaps+policyGaps > 0 {
				a.printf(msgRFClock, clientGaps, policyGaps)
			}
			if coverage.unknown > 0 {
				a.printf(msgRFUnknown, coverage.unknown)
			}
			return a.renderRF(report, top)
		},
	}
	cmd.Flags().StringVar(&band, "band", "", flagBand)
	cmd.Flags().IntVar(&top, "top", 20, flagTop)
	return cmd
}

// A gap in one join does not invalidate the AP channel plan or another
// join. Missing receipts are reported separately by the query reader.
func rfClockGaps(ix *wireless.Index) (clients, policies int) {
	for _, s := range ix.Snapshots() {
		if !s.AccessPoints.Status.Complete() || len(s.AccessPoints.Facts) == 0 {
			continue
		}
		at := s.AccessPoints.ObservedAt
		if s.Clients.Status.Complete() && len(s.Clients.Facts) > 0 && !wireless.SessionTimeVerified(s.Clients.ObservedAt, at) {
			clients++
		}
		if s.Configuration.Status.Complete() && !wireless.SessionTimeVerified(s.Configuration.ObservedAt, at) {
			policies++
		}
	}
	return clients, policies
}

// rfReport is the fleet RF picture.
type rfReport struct {
	Channels []channelRow   `json:"channels"`
	APs      []apQualityRow `json:"aps"`
	Policies []policyRow    `json:"policies"`
}

// channelRow is the channel plan of one AP group on one band.
type channelRow struct {
	usageSamples, noiseSamples int
	Controller                 wireless.Controller `json:"controller"`
	Group                      string              `json:"group"`
	Band                       wireless.Band       `json:"band"`
	Radios                     int                 `json:"radios"`
	Channels                   map[int]int         `json:"channels"`
	Busy                       int                 `json:"busy"`
	Noisy                      int                 `json:"noisy"`
	PowerMin                   int                 `json:"power_min"`
	PowerMax                   int                 `json:"power_max"`
}

// busyUsage and noisyFloor mark radios worth a look in the channel plan.
const (
	busyUsage  = 70
	noisyFloor = -80
)

type channelCoverage struct {
	conflict bool
	unknown  int
}

func channelPlan(ix *wireless.Index, want wireless.Band) ([]channelRow, channelCoverage) {
	var coverage channelCoverage
	type key struct {
		host, group string
		band        wireless.Band
	}
	rows := map[key]*channelRow{}
	var order []key
	for v := range ix.AccessPoints() {
		coverage.conflict = coverage.conflict || v.APConflict
		if v.APConflict || !v.AP.Running() {
			continue
		}
		for _, r := range v.AP.Radios {
			b := r.Band()
			switch {
			case r.Channel <= 0 || want != wireless.BandUnset && b != want:
				continue
			case !r.OperationalKnown():
				coverage.unknown++
				continue
			case !r.Up:
				continue
			}
			k := key{v.Controller.Host, v.AP.Group, b}
			row, ok := rows[k]
			if !ok {
				row = &channelRow{Controller: v.Controller, Group: v.AP.Group, Band: b, Channels: map[int]int{}, PowerMin: math.MaxInt}
				rows[k] = row
				order = append(order, k)
			}
			row.observe(&r)
		}
	}
	out := make([]channelRow, 0, len(order))
	for _, k := range order {
		out = append(out, *rows[k])
	}
	return out, coverage
}

func (row *channelRow) observe(r *wireless.Radio) {
	row.Radios++
	row.Channels[r.Channel]++
	if r.Measured() {
		row.usageSamples++
		if r.Usage >= busyUsage {
			row.Busy++
		}
	}
	if n, ok := r.Noise(); ok {
		row.noiseSamples++
		if n > noisyFloor {
			row.Noisy++
		}
	}
	row.PowerMin, row.PowerMax = min(row.PowerMin, r.MaxPower), max(row.PowerMax, r.MaxPower)
}

// apQualityRow summarizes the link quality of one AP's clients.
type apQualityRow struct {
	Controller wireless.Controller `json:"controller"`
	AP         string              `json:"ap"`
	Clients    int                 `json:"clients"`
	Band24     int                 `json:"band_24"`
	Band5      int                 `json:"band_5"`
	Band6      int                 `json:"band_6"`
	Mean       int                 `json:"mean"`
	P10        int                 `json:"p10"`
	Poor       int                 `json:"poor"`
	Cause      quality.Cause       `json:"cause,omitempty"`
}

// minRanked is the fewest clients for an AP's percentile to mean much.
const minRanked = 3

type apScores struct {
	row    apQualityRow
	scores []int
	causes map[quality.Cause]int
}

func (x *apScores) add(band wireless.Band, score quality.Score) {
	x.row.Clients++
	x.scores = append(x.scores, score.Total)
	switch band {
	case wireless.Band2G4:
		x.row.Band24++
	case wireless.Band5G:
		x.row.Band5++
	case wireless.Band6G:
		x.row.Band6++
	case wireless.BandUnset:
	}
	if score.Grade == quality.GradeFair || score.Grade == quality.GradePoor {
		x.row.Poor++
		x.causes[score.Cause]++
	}
}

// apQuality scores every client and aggregates per AP, worst first by
// the 10th percentile — the experience of the unluckiest users.
func apQuality(ix *wireless.Index, p quality.Profile) []apQualityRow {
	per := map[*wireless.AccessPoint]*apScores{}
	var order []*apScores
	for v := range ix.Associations() {
		if !v.APVerified {
			continue
		}
		total, grade, cause := p.Classify(quality.InputOf(&v))
		if grade == quality.GradeUnknown {
			continue
		}
		x, ok := per[v.AP]
		if !ok {
			x = &apScores{row: apQualityRow{Controller: v.Controller, AP: v.Client.APName}, causes: map[quality.Cause]int{}}
			per[v.AP] = x
			order = append(order, x)
		}
		x.add(v.Band(), quality.Score{Total: total, Grade: grade, Cause: cause})
	}
	out := make([]apQualityRow, 0, len(order))
	for _, x := range order {
		if len(x.scores) < minRanked {
			continue
		}
		slices.Sort(x.scores)
		sum := 0
		for _, s := range x.scores {
			sum += s
		}
		x.row.Mean = sum / len(x.scores)
		x.row.P10 = x.scores[len(x.scores)/10]
		for c, n := range x.causes {
			if n > x.causes[x.row.Cause] || n == x.causes[x.row.Cause] && c < x.row.Cause {
				x.row.Cause = c
			}
		}
		out = append(out, x.row)
	}
	slices.SortStableFunc(out, func(a, b apQualityRow) int {
		return cmp.Or(cmp.Compare(a.P10, b.P10), cmp.Compare(b.Poor, a.Poor),
			cmp.Compare(a.Controller.Host, b.Controller.Host), cmp.Compare(a.AP, b.AP))
	})
	return out
}

// policyRow is one radio policy issue.
type policyRow struct {
	Controller wireless.Controller `json:"controller"`
	Issue      roam.PolicyIssue    `json:"issue"`
}

func policyIssues(ix *wireless.Index) []policyRow {
	var out []policyRow
	configs := make(map[string]*wireless.RadioPolicies)
	for _, s := range ix.Snapshots() {
		if cfg, ok := s.Config(); ok && s.Configuration.Status.Complete() && s.AccessPoints.Status.Complete() &&
			wireless.SessionTimeVerified(s.Configuration.ObservedAt, s.AccessPoints.ObservedAt) {
			configs[s.Controller.Host] = cfg.RadioPolicies()
		}
	}
	for v := range ix.AccessPoints() {
		cfg := configs[v.Controller.Host]
		if cfg == nil || v.APConflict {
			continue
		}
		issues, _ := roam.CheckPolicyIndexed(cfg, v.AP)
		for _, issue := range issues {
			out = append(out, policyRow{Controller: v.Controller, Issue: issue})
		}
	}
	return out
}

func (a *app) renderRF(r rfReport, top int) error {
	a.rfOverview(r)
	a.printf(msgRFChannels)
	slices.SortStableFunc(r.Channels, func(a, b channelRow) int {
		return cmp.Or(cmp.Compare(b.Busy, a.Busy), cmp.Compare(b.Noisy, a.Noisy), cmp.Compare(b.Radios, a.Radios))
	})
	header := headChannels
	if a.verbose {
		header = append(slices.Clone(header), headChannelDetail...)
	}
	t := newTable(header...)
	for _, c := range r.Channels {
		row := []string{c.Controller.Label(), dash(c.Group), c.Band.String(), fmt.Sprint(c.Radios), peakChannel(c.Channels),
			sampleRatio(c.Busy, c.usageSamples), sampleRatio(c.Noisy, c.noiseSamples)}
		if a.verbose {
			power := "-"
			if c.PowerMin > 0 {
				power = fmt.Sprintf("%d–%d dBm", c.PowerMin, c.PowerMax)
			}
			row = append(row, channelText(c.Channels), power)
		}
		t.add(row...)
	}
	if err := a.list(t); err != nil {
		return err
	}
	a.printf(msgRFQuality, min(top, len(r.APs)))
	q := newTable(headAPQuality...)
	for _, row := range r.APs[:min(top, len(r.APs))] {
		q.add(row.Controller.Label(), row.AP, fmt.Sprint(row.Clients), fmt.Sprintf("%d/%d/%d", row.Band24, row.Band5, row.Band6),
			fmt.Sprint(row.Mean), fmt.Sprint(row.P10), sampleRatio(row.Poor, row.Clients), dash(row.Cause.Word()))
	}
	if err := q.render(a.env.Stdout); err != nil {
		return err
	}
	if len(r.Policies) == 0 {
		return nil
	}
	a.printf(msgRFPolicy, len(r.Policies))
	p := newTable(headPolicy...)
	for _, row := range r.Policies[:min(top, len(r.Policies))] {
		p.add(row.Controller.Label(), row.Issue.AP, intCell(row.Issue.RadioID), row.Issue.Code.Word())
	}
	return p.render(a.env.Stdout)
}

// channelText lists channels by use: "36:4 44:2 149:1".
func channelText(m map[int]int) string {
	chs := make([]int, 0, len(m))
	for ch := range m {
		chs = append(chs, ch)
	}
	slices.SortFunc(chs, func(a, b int) int { return cmp.Or(cmp.Compare(m[b], m[a]), cmp.Compare(a, b)) })
	parts := make([]string, len(chs))
	for i, ch := range chs {
		parts[i] = fmt.Sprintf("%d:%d", ch, m[ch])
	}
	return strings.Join(parts, " ")
}

// peakChannel breaks ties by lower channel number. The complete plan
// remains available in JSON.
func peakChannel(counts map[int]int) string {
	ch, peak := 0, 0
	for c, n := range counts {
		if n > peak || n == peak && c < ch {
			ch, peak = c, n
		}
	}
	if peak == 0 {
		return "-"
	}
	return fmt.Sprintf("%d × %d", ch, peak)
}

func sampleRatio(n, total int) string {
	if total == 0 {
		return "-"
	}
	return fmt.Sprintf("%d/%d", n, total)
}

func (a *app) rfOverview(r rfReport) {
	var radios, busy, usage, noisy, noise, poor, clients int
	for _, c := range r.Channels {
		radios += c.Radios
		busy += c.Busy
		usage += c.usageSamples
		noisy += c.Noisy
		noise += c.noiseSamples
	}
	for _, p := range r.APs {
		poor += p.Poor
		clients += p.Clients
	}
	a.printf(msgRFTotals, sampleRatio(busy, usage), busyUsage, sampleRatio(noisy, noise), noisyFloor, radios)
	a.printf(msgRFLoad, len(r.APs), sampleRatio(poor, clients), len(r.Policies))
	a.printf(msgRFHint)
	if i := slices.IndexFunc(r.APs, func(p apQualityRow) bool { return p.Poor > 0 }); i >= 0 {
		p := r.APs[i]
		a.printf(msgRFCheck, p.Controller.Label(), p.AP, p.P10, p.Poor, p.Clients, p.Cause.Advice())
	}
	a.printf(msgHealthStep, a.nextCommand("health", "--focus", "rf", "--detail"))
}

func parseBand(s string) (wireless.Band, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return wireless.BandUnset, nil
	case "2.4g", "2.4", "2g", "24":
		return wireless.Band2G4, nil
	case "5g", "5":
		return wireless.Band5G, nil
	case "6g", "6":
		return wireless.Band6G, nil
	}
	return wireless.BandUnset, fmt.Errorf("%w: unknown band %q", ncli.ErrUsage, s)
}
