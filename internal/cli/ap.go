package cli

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

type apFilter struct {
	state    wireless.APState
	weak     int
	abnormal bool
	reports  map[*wireless.AccessPoint]health.APAssessment
	peers    map[*wireless.AccessPoint]apPeer
}

func (f *apFilter) flags() []string {
	var flags []string
	if f.weak > 0 {
		flags = append(flags, "--weak", fmt.Sprint(f.weak))
	}
	if f.state != "" {
		flags = append(flags, "--state", string(f.state))
	}
	if f.abnormal {
		flags = append(flags, "--abnormal")
	}
	return flags
}

func (a *app) matchesAP(f *apFilter, ap *wireless.AccessPoint) bool {
	if f.state != "" && ap.State != f.state {
		if !ap.State.Known() && a.partialRead == nil {
			a.partialRead = fmt.Errorf("%w，%s", errIncomplete, apNoState)
		}
		return false
	}
	if !f.abnormal {
		return true
	}
	peer := f.peers[ap]
	report := f.reports[ap]
	if report.Missing && a.partialRead == nil {
		a.partialRead = fmt.Errorf("%w，%s", errIncomplete, apMissingMeasurements)
	}
	return peer.Conflict || len(report.Alerts) > 0 || len(f.reports[peer.AP].Alerts) > 0
}

func (a *app) apCommand() *cobra.Command {
	var state string
	var filter apFilter
	cmd := &cobra.Command{
		Use: apUsage, Short: shortAP, Long: apLong, Args: cobra.MaximumNArgs(1), Example: apExamples,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("state") {
				switch strings.ToLower(state) {
				case "idle":
					filter.state = wireless.APIdle
				case "run":
					filter.state = wireless.APRun
				default:
					return fmt.Errorf("%w: %s", ncli.ErrUsage, apInvalidState)
				}
			}
			var q wireless.Query
			if len(args) > 0 {
				parsed, err := wireless.ParseQuery(args[0])
				if err != nil {
					return err
				}
				q = parsed
			}
			ix, err := a.index(cmd.Context(), wireless.APDimensions(len(args) > 0)...)
			if err != nil {
				return err
			}
			if filter.abnormal || !a.json && len(args) != 0 {
				filter.peers = apPeers(ix)
				filter.reports, err = a.apAlerts(cmd.Context(), ix)
				if err != nil && (filter.abnormal || cmd.Context().Err() != nil) {
					return err
				}
			}
			a.lookupScope(ix)
			if len(args) == 0 {
				return a.listAccessPoints(cmd, ix, &filter)
			}
			return a.showAPDetails(cmd, ix, q, &filter)
		},
	}
	cmd.Flags().IntVar(&filter.weak, "weak", 0, flagWeak)
	cmd.Flags().StringVar(&state, "state", "", apFlagState)
	cmd.Flags().BoolVar(&filter.abnormal, "abnormal", false, apFlagAbnormal)
	return cmd
}

func (a *app) apAlerts(ctx context.Context, ix *wireless.Index) (map[*wireless.AccessPoint]health.APAssessment, error) {
	in, err := a.cfg.Inspector(ctx)
	if err != nil {
		return nil, err
	}
	return in.APAlerts(ctx, ix)
}

func (a *app) showAPDetails(cmd *cobra.Command, ix *wireless.Index, q wireless.Query, filter *apFilter) error {
	details := apDetails(ix, q, filter.weak)
	details = slices.DeleteFunc(details, func(d apDetail) bool { return !a.matchesAP(filter, d.AP) })
	if len(details) == 0 {
		err := a.noMatches(q.String(), []apDetail{})
		if !a.json {
			a.lookupMiss()
		}
		return err
	}
	matches := details
	if cmd.Flags().Changed("limit") && a.limit > 0 {
		details = details[:min(len(details), a.limit)]
	}
	if a.json {
		a.prepareAPDetails(details, filter.weak)
		return a.emitJSON(details)
	}
	if len(matches) > 1 {
		a.printf(msgLookupAPs, len(matches))
	}
	if !a.verbose && len(matches) > 1 {
		views := make([]wireless.APView, len(matches))
		for i := range matches {
			views[i] = matches[i].APView
		}
		a.apChoicesForLookup(views, filter.flags()...)
		// Preserve both AC panels for a named AP. For a broad search,
		// retain the same checks but avoid pages of unrelated diagnoses.
		if filter.weak == 0 && slices.ContainsFunc(views, func(v wireless.APView) bool {
			return !strings.EqualFold(v.AP.Name, views[0].AP.Name)
		}) {
			a.prepareAPDetails(details, filter.weak)
			a.printf(msgLookupExpand)
			return a.list(apsTable(ix, views))
		}
	}
	hosts := make(map[string]bool)
	for i := range details {
		hosts[details[i].Controller.Host] = true
	}
	history, err := a.apHistoryFor(cmd.Context(), ix, hosts)
	if err != nil {
		return err
	}
	for i, d := range details {
		if i > 0 {
			a.printf("\n")
		}
		a.printf(msgAPTitle, d.AP.Name, d.Controller.Label())
		a.explainAP(ix, d, filter, history[d.AP])
		a.prepareAPDetails(details[i:i+1], filter.weak)
		if err := a.renderAP(details[i]); err != nil {
			return err
		}
	}
	return nil
}

func (a *app) weakAPs(ix *wireless.Index, weak int) map[*wireless.AccessPoint]bool {
	var matched map[*wireless.AccessPoint]bool
	if weak > 0 {
		matched = map[*wireless.AccessPoint]bool{}
		for v := range ix.Associations() {
			if v.Client.RSSI <= 0 || !v.APVerified && weakSignal(v.Client, weak) {
				a.missingSignal()
			} else if weakSignal(v.Client, weak) {
				matched[v.AP] = true
			}
		}
	}
	return matched
}

func (a *app) listAccessPoints(cmd *cobra.Command, ix *wireless.Index, filter *apFilter) error {
	weak := filter.weak
	views := []wireless.APView{}
	matched := a.weakAPs(ix, weak)
	var tunnels wireless.TunnelView
	if weak > 0 {
		// A station reported only on a standby still belongs to that AC.
		// Prefer the primary AP only if it also has a qualifying station.
		tunnels, ix = ix.Tunnels(), ix.Physical()
	}
	for v := range ix.AccessPoints() {
		if v.APConflict && a.partialRead == nil {
			a.partialRead = errIncomplete
		}
		if weak > 0 && (!matched[v.AP] || matched[tunnels.APPrimary(v.AP)]) {
			continue
		}
		if !a.matchesAP(filter, v.AP) {
			continue
		}
		views = append(views, v)
	}
	// Problems first: APs that are not running, then by load.
	slices.SortStableFunc(views, func(x, y wireless.APView) int {
		return cmp.Or(cmp.Compare(boolRank(x.AP.Running()), boolRank(y.AP.Running())), cmp.Compare(y.Clients, x.Clients),
			cmp.Compare(x.Controller.Host, y.Controller.Host), cmp.Compare(x.AP.Name, y.AP.Name))
	})
	if a.json {
		// Preserve complete historical exports unless the caller asks for a limit.
		if cmd.Flags().Changed("limit") && a.limit > 0 {
			views = views[:min(len(views), a.limit)]
		}
		return a.emitJSON(views)
	}
	a.printf(msgSectionAPs, len(views))
	if filter.abnormal || filter.state == wireless.APIdle {
		return a.apProblems(cmd.Context(), ix, views, filter)
	}
	return a.list(apsTable(ix, views))
}

type apDetail = wireless.APDetail

// The weak filter needs the reporting AC's radio and BSS evidence. Keep
// both details when distinct weak stations exist on both sides. A different
// RSSI on a verified replica must never turn it into a second station.
func apDetails(ix *wireless.Index, q wireless.Query, weak int) []apDetail {
	details := ix.FindAPs(q)
	if weak <= 0 || len(details) < 2 || ix.Tunnels().Totals().BackupReplicas == 0 {
		return details
	}
	tunnels := ix.Tunnels()
	weakOn := make(map[*wireless.AccessPoint]bool)
	for i := range details {
		d := &details[i]
		weakOn[d.AP] = slices.ContainsFunc(d.Clients, func(v wireless.ClientView) bool {
			return v.APVerified && weakSignal(v.Client, weak)
		})
	}
	skip := make(map[*wireless.AccessPoint]bool)
	for i := range details {
		ap := details[i].AP
		primary := tunnels.APPrimary(ap)
		if primaryWeak, selected := weakOn[primary]; selected && !details[i].APConflict {
			if !weakOn[ap] {
				skip[ap] = true
			} else if !primaryWeak {
				skip[primary] = true
			}
		}
	}
	return slices.DeleteFunc(details, func(d apDetail) bool { return skip[d.AP] })
}

func orderAPClients(d *apDetail, weak int) {
	if weak > 0 {
		d.Clients = slices.DeleteFunc(d.Clients, func(c wireless.ClientView) bool {
			return c.Client.RSSI <= 0 || c.Client.RSSI >= weak
		})
	}
	slices.SortStableFunc(d.Clients, func(x, y wireless.ClientView) int {
		return cmp.Or(cmp.Compare(boolRank(x.Client.RSSI <= 0), boolRank(y.Client.RSSI <= 0)), cmp.Compare(x.Client.RSSI, y.Client.RSSI))
	})
}

func (a *app) renderAP(d apDetail) error {
	ap := d.AP
	echo := "-"
	if _, ok := ap.EchoSample(); ok {
		echo = fmt.Sprintf("%d/%d", ap.LostEchoes, ap.EchoRequests)
	}
	a.printf(msgAPInfo, dash(string(ap.State)), dash(ap.TunnelRole.String()), dash(ap.Model), dash(ap.Serial), addrCell(ap.IP), macCell(ap.MAC), dash(ap.Group),
		dash(ap.Software), durationCell(ap.Online), durationCell(ap.Uptime), dash(ap.RebootReason), dash(ap.Power), echo)
	radios := newTable(headRadios...)
	for _, r := range ap.Radios {
		state := "Down"
		if r.AdministrativeOnly && r.AdminUp != nil {
			state = apAdminDisabled
			if *r.AdminUp {
				state = apAdminEnabled
			}
		} else if !r.OperationalKnown() {
			state = "-"
		} else if r.Up {
			state = "Up"
		}
		channel := intCell(r.Channel)
		if r.ChannelMode != "" {
			channel += "(" + r.ChannelMode + ")"
		}
		noise := "-"
		if n, ok := r.Noise(); ok {
			noise = fmt.Sprintf("%d dBm", n)
		}
		power := "-"
		if r.MaxPower > 0 {
			power = fmt.Sprintf("%d dBm", r.MaxPower)
		}
		radios.add(fmt.Sprint(r.ID), state, dash(r.Type), channel, dash(r.Bandwidth), power,
			usageCell(&r), noise, macCell(r.BSSID))
	}
	a.printf("\n")
	if err := radios.render(a.env.Stdout); err != nil {
		return err
	}
	if d.APConflict {
		a.printf(msgAPConflict)
		return nil
	}
	if len(d.BSS) > 0 {
		bss := newTable(headBSS...)
		for _, b := range d.BSS {
			bss.add(fmt.Sprint(b.RadioID), macCell(b.BSSID), b.SSID, b.Template, intCell(b.VLAN), dash(b.AKM), dash(b.UserAuth))
		}
		a.printf("\n")
		if err := bss.render(a.env.Stdout); err != nil {
			return err
		}
	}
	a.printf("\n"+msgAPClientsTitle, len(d.Clients))
	t := newTable(headAPClients...)
	for _, v := range d.Clients {
		c := v.Client
		t.add(macCell(c.MAC), addrCell(c.IPv4), dash(username(v)), c.SSID, fmt.Sprintf("R%d/%s", c.RadioID, dash(associationBand(&v).String())),
			rssiCell(c.RSSI), fmt.Sprintf("%.0f/%.0f", c.RxRate, c.TxRate), dash(v.Access.String()), durationCell(c.Online))
	}
	return a.list(t)
}

// boolRank orders false before true.
func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (a *app) missingSignal() {
	if a.partialRead == nil {
		a.partialRead = fmt.Errorf("%w，部分终端缺少信号或无法核实所属 AP", errIncomplete)
	}
}

func weakSignal(c *wireless.Client, threshold int) bool {
	return c.RSSI > 0 && c.RSSI < threshold
}

func (a *app) prepareAPDetails(details []apDetail, weak int) {
	for i := range details {
		d := &details[i]
		if d.APConflict && a.partialRead == nil {
			a.partialRead = errIncomplete
		}
		if weak > 0 {
			d.Clients = slices.DeleteFunc(d.Clients, func(v wireless.ClientView) bool {
				if v.Client.RSSI <= 0 || !v.APVerified && weakSignal(v.Client, weak) {
					a.missingSignal()
					return true
				}
				return false
			})
		}
		orderAPClients(d, weak)
	}
}
