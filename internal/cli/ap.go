package cli

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/spf13/cobra"

	"github.com/gatework/wireless"
)

func (a *app) apCommand() *cobra.Command {
	var weak int
	cmd := &cobra.Command{
		Use: "ap [AP名|IP|MAC|序列号]", Short: shortAP, Args: cobra.MaximumNArgs(1),
		Example: "  wireless ap                 # 全部 AP\n  wireless ap AP-1F-01          # 详情、射频、BSS 与终端\n  wireless ap AP-1F-01 --weak 20",
		RunE: func(cmd *cobra.Command, args []string) error {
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
			if len(args) == 0 {
				return a.listAccessPoints(cmd, ix, weak)
			}
			details := ix.FindAPs(q)
			if len(details) == 0 {
				return a.noMatches(q.String(), []apDetail{})
			}
			if cmd.Flags().Changed("limit") && a.limit > 0 {
				details = details[:min(len(details), a.limit)]
			}
			a.prepareAPDetails(details, weak)

			if a.json {
				return a.emitJSON(details)
			}
			for i, d := range details {
				if i > 0 {
					a.printf("\n")
				}
				if err := a.renderAP(d); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&weak, "weak", 0, flagWeak)
	return cmd
}

func (a *app) weakAPs(ix *wireless.Index, weak int) map[*wireless.AccessPoint]bool {
	var matched map[*wireless.AccessPoint]bool
	if weak > 0 {
		matched = map[*wireless.AccessPoint]bool{}
		for v := range ix.Associations() {
			if v.Client.RSSI <= 0 || v.AP == nil && weakSignal(v.Client, weak) {
				a.missingSignal()
			} else if weakSignal(v.Client, weak) {
				matched[v.AP] = true
			}
		}
	}
	return matched
}

func (a *app) listAccessPoints(cmd *cobra.Command, ix *wireless.Index, weak int) error {
	views := []wireless.APView{}
	matched := a.weakAPs(ix, weak)
	for v := range ix.AccessPoints() {
		if v.APConflict && a.partialRead == nil {
			a.partialRead = errIncomplete
		}
		if weak > 0 && !matched[v.AP] {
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
	return a.list(apsTable(views))
}

type apDetail = wireless.APDetail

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
	a.printf(msgAPTitle, ap.Name, d.Controller.Label())
	echo := "-"
	if _, ok := ap.EchoSample(); ok {
		echo = fmt.Sprintf("%d/%d", ap.LostEchoes, ap.EchoRequests)
	}
	a.printf(msgAPInfo, dash(string(ap.State)), dash(ap.Model), dash(ap.Serial), addrCell(ap.IP), macCell(ap.MAC), dash(ap.Group),
		dash(ap.Software), durationCell(ap.Online), durationCell(ap.Uptime), dash(ap.RebootReason), dash(ap.Power), echo)
	radios := newTable(headRadios...)
	for _, r := range ap.Radios {
		state := "Down"
		if r.StateUnknown {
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
		radios.add(fmt.Sprint(r.ID), state, dash(r.Type), channel, dash(r.Bandwidth), fmt.Sprintf("%d dBm", r.MaxPower),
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
		t.add(macCell(c.MAC), addrCell(c.IPv4), dash(username(v)), c.SSID, fmt.Sprintf("R%d/%s", c.RadioID, dash(v.Band().String())),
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
		if weak > 0 && slices.ContainsFunc(d.Clients, func(v wireless.ClientView) bool { return v.Client.RSSI <= 0 }) {
			a.missingSignal()
		}
		orderAPClients(d, weak)
	}
}
