package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/set"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/conflict"
)

func (a *app) findCommand() *cobra.Command {
	return &cobra.Command{
		Use: "find <IP|网段|MAC|MAC片段|账号|AP名>", Short: shortFind, Args: cobra.ExactArgs(1),
		Example: "  wireless find 192.0.2.10\n  wireless find d5c7\n  wireless find 192.0.2.0/24\n  wireless find 10002001\n  wireless find AP-1F-01",
		RunE: func(cmd *cobra.Command, args []string) error {
			q, err := wireless.ParseQuery(args[0])
			if err != nil {
				return err
			}
			ix, err := a.index(cmd.Context(), wireless.StationDimensions()...)
			if err != nil {
				return err
			}
			a.lookupScope(ix)
			return a.writeMatches(ix, q, ix.Find(q))
		},
	}
}

// writeMatches preserves the lookup outcome across text and JSON output.
func (a *app) writeMatches(ix *wireless.Index, q wireless.Query, r wireless.Result, clientFlags ...string) error {
	if a.json {
		if err := a.emitJSON(r); err != nil {
			return err
		}
	} else if r.Empty() {
		a.printf(msgNotFound, q.String())
		a.lookupMiss()
	} else {
		if err := a.renderResult(ix, r); err != nil {
			return err
		}
		a.clientChoices(r.Clients, clientFlags...)
		a.apChoicesForLookup(r.APs)
	}
	if r.Empty() {
		return errNotFound
	}
	return nil
}

// noMatches preserves a command's typed, empty result in machine output.
func (a *app) noMatches(query string, empty any) error {
	if a.json {
		if err := a.emitJSON(empty); err != nil {
			return err
		}
	} else {
		a.printf(msgNotFound, query)
	}
	return errNotFound
}

func (a *app) renderResult(ix *wireless.Index, r wireless.Result) error {
	conflicts := groupConflicts(r.Conflicts)
	sections := []struct {
		title string
		n     int
		t     *table
	}{
		{msgSectionClients, len(r.Clients), clientsTable(r.Clients)},
		{msgSectionOrphans, len(r.Sessions), sessionsTable(r.Sessions)},
		{msgSectionAPs, len(r.APs), apsTable(ix, r.APs)},
		{msgSectionConfl, len(conflicts), conflictsTable(conflicts)},
		{msgSectionBlocked, len(r.Blocked), blockedTable(r.Blocked)},
	}
	first := true
	for _, s := range sections {
		if s.n == 0 {
			continue
		}
		if !first {
			a.printf("\n")
		}
		first = false
		a.printf(s.title, s.n)
		if err := a.list(s.t); err != nil {
			return err
		}
	}
	return nil
}

func clientsTable(views []wireless.ClientView) *table {
	t := newTable(headFindClients...)
	for _, v := range views {
		c := v.Client
		t.add(v.Controller.Label(), c.APName, fmt.Sprintf("R%d/%s ch%d", c.RadioID, dash(associationBand(&v).String()), c.Channel), c.SSID,
			intCell(c.VLAN), addrCell(c.IPv4), macCell(c.MAC), dash(username(v)), dash(v.Access.String()),
			rssiCell(c.RSSI), durationCell(c.Online))
	}
	return t
}

func sessionsTable(views []wireless.SessionView) *table {
	return sessionTable(views, nil)
}

func sessionTable(views []wireless.SessionView, states map[*wireless.AuthSession]string) *table {
	header := headSessions
	if states != nil {
		header = append([]string{authColumn}, header...)
	}
	t := newTable(header...)
	for _, v := range views {
		s := v.Session
		row := []string{v.Controller.Label(), s.Kind.String(), macCell(s.MAC), dash(s.Username), dash(s.Domain), dash(s.Method),
			addrCell(s.IPv4), dash(s.APName), dash(s.SSID), intCell(s.AuthorizedVLAN), durationCell(s.Online)}
		if states != nil {
			row = append([]string{firstNonEmpty(states[s], accessUnknown)}, row...)
		}
		t.add(row...)
	}
	return t
}

func apsTable(ix *wireless.Index, views []wireless.APView) *table {
	t := newTable(headAPs...)
	for _, v := range views {
		ap := v.AP
		s, _ := ix.Snapshot(v.Controller.Host)
		count := apClientCount(s, v.APConflict, v.Clients)
		t.add(v.Controller.Label(), ap.Name, dash(string(ap.State)), dash(ap.TunnelRole.String()), dash(ap.Model), addrCell(ap.IP), macCell(ap.MAC),
			count, durationCell(ap.Online), dash(ap.Software))
	}
	return t
}

func blockedTable(views []wireless.BlockedView) *table {
	t := newTable(headBlocked...)
	for _, v := range views {
		t.add(v.Controller.Label(), macCell(v.Entry.MAC), v.Entry.Source, dash(v.Entry.Detail))
	}
	return t
}

// conflictGroup aggregates the conflict history of one IP on one
// controller.
type conflictGroup struct {
	Controller wireless.Controller `json:"controller"`
	IP         string              `json:"ip"`
	Count      int                 `json:"count"`
	Latest     time.Time           `json:"latest"`
	MACs       []wireless.MAC      `json:"macs"`
}

func groupConflicts(views []wireless.ConflictView) []conflictGroup {
	type key struct{ host, ip string }
	index := map[key]int{}
	var out []conflictGroup
	for _, v := range views {
		k := key{v.Controller.Host, v.Conflict.IP.String()}
		i, ok := index[k]
		if !ok {
			i = len(out)
			index[k] = i
			out = append(out, conflictGroup{Controller: v.Controller, IP: k.ip})
		}
		g := &out[i]
		g.Count++
		if v.Conflict.At.After(g.Latest) {
			g.Latest = v.Conflict.At
		}
		for _, m := range []wireless.MAC{v.Conflict.NewMAC, v.Conflict.OldMAC} {
			if !slices.Contains(g.MACs, m) {
				g.MACs = append(g.MACs, m)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b conflictGroup) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), b.Latest.Compare(a.Latest))
	})
	return out
}

func conflictsTable(groups []conflictGroup) *table {
	t := newTable(headConflicts...)
	for _, g := range groups {
		macs := make([]string, len(g.MACs))
		for i, m := range g.MACs {
			macs[i] = m.H3C()
		}
		t.add(g.Controller.Label(), g.IP, fmt.Sprint(g.Count), timeCell(g.Latest), strings.Join(macs, " "))
	}
	return t
}

func (a *app) conflictsCommand() *cobra.Command {
	var ip string
	var days int
	cmd := &cobra.Command{
		Use: "conflicts", Short: shortConflicts, Args: cobra.NoArgs,
		Example: "  wireless conflicts --days 7\n  wireless conflicts --ip 192.0.2.0/24",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var q *wireless.Query
			if cmd.Flags().Changed("ip") {
				parsed, err := wireless.ParseQuery(ip)
				_, address := parsed.Addr()
				_, prefix := parsed.Prefix()
				if err != nil || !address && !prefix {
					return fmt.Errorf("%w: %s", ncli.ErrUsage, errInvalidIP)
				}
				q = &parsed
			}
			ix, err := a.index(cmd.Context(), wireless.DimensionConflicts, wireless.DimensionClients)
			if err != nil {
				return err
			}
			if !a.json {
				a.observationSummary(ix)
			}
			var groups []conflict.Group
			for _, s := range ix.Snapshots() {
				var since time.Time
				if days > 0 {
					since = s.ConflictTime().AddDate(0, 0, -days)
				}
				for _, g := range conflict.Analyze(s, since) {
					if q == nil || q.MatchAddr(g.IP) {
						groups = append(groups, g)
					}
				}
			}
			if len(groups) == 0 {
				return a.noMatches(ip, []conflict.Group{})
			}
			slices.SortStableFunc(groups, func(x, y conflict.Group) int {
				return cmp.Or(cmp.Compare(y.Count, x.Count), y.Latest.Compare(x.Latest),
					cmp.Compare(x.Controller.Host, y.Controller.Host), x.IP.Compare(y.IP))
			})
			if a.json {
				return a.emitJSON(groups)
			}
			return a.renderConflicts(groups, ix)
		},
	}
	cmd.Flags().StringVar(&ip, "ip", "", flagIP)
	cmd.Flags().IntVar(&days, "days", 0, flagDays)
	return cmd
}

// renderConflicts shows a per-pattern summary with advice, then the
// addresses, with multiple current claimants first, then by frequency.
func (a *app) renderConflicts(groups []conflict.Group, ix *wireless.Index) error {
	current := a.conflictOverview(groups, ix)
	counts := map[conflict.Pattern]int{}
	for _, g := range groups {
		counts[g.Pattern]++
	}
	a.printf(msgSectionConfl, len(groups))
	for _, p := range []conflict.Pattern{conflict.PatternShared, conflict.PatternPair, conflict.PatternSporadic} {
		if counts[p] > 0 {
			a.printf(msgConflictPattern, p.Word(), counts[p], p.Advice())
		}
	}
	a.printf("\n")
	t := newTable(headConflictGroups...)
	for _, g := range groups {
		var notes []string
		if g.Foreign {
			notes = append(notes, noteForeign)
		}
		for _, b := range g.Batches {
			notes = append(notes, fmt.Sprintf(noteBatch, b.OUI, b.Count))
		}
		macs := make([]string, 0, min(len(g.MACs), 3))
		for _, m := range g.MACs[:min(len(g.MACs), 3)] {
			macs = append(macs, m.H3C())
		}
		if len(g.MACs) > 3 {
			macs = append(macs, fmt.Sprintf("…+%d", len(g.MACs)-3))
		}
		t.add(g.Controller.Label(), g.IP.String(), fmt.Sprint(g.Count), timeCell(g.Latest), g.Pattern.Word(), current[conflictKey{g.Controller.Host, g.IP}],
			strings.Join(macs, " "), dash(strings.Join(notes, "；")))
	}
	return a.list(t)
}

func (a *app) authCommand() *cobra.Command {
	var method, user, ssid, vlans string
	cmd := &cobra.Command{
		Use: "auth", Short: shortAuth, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			filter := sessionFilter{method: method, user: strings.ToLower(user), ssid: ssid}
			if err := filter.vlans.UnmarshalText([]byte(vlans)); err != nil {
				return fmt.Errorf("%w: --vlan: %w", ncli.ErrUsage, err)
			}
			if method != "" && method != "dot1x" && method != "mac" {
				return fmt.Errorf("%w: --method %q", ncli.ErrUsage, method)
			}
			a.joinAuth = !a.json && !a.live
			ix, err := a.index(cmd.Context(), wireless.DimensionDot1X, wireless.DimensionMAC)
			if err != nil {
				return err
			}
			if !a.json {
				a.observationSummary(ix)
			}
			views := filter.views(ix.Snapshots())
			if len(views) == 0 {
				return a.noMatches(strings.TrimSpace(method+" "+user+" "+ssid+" "+vlans), []wireless.SessionView{})
			}
			if a.json {
				return a.emitJSON(views)
			}
			states := a.sessionOverview(ix, views)
			if err := a.list(sessionTable(views, states)); err != nil {
				return err
			}
			a.printf("\n" + msgStatsTitle)
			return sessionStats(views).render(a.env.Stdout)
		},
	}
	f := cmd.Flags()
	f.StringVar(&method, "method", "", flagMethod)
	f.StringVar(&user, "user", "", flagUser)
	f.StringVar(&ssid, "ssid", "", flagSSID)
	f.StringVar(&vlans, "vlan", "", flagVLAN)
	return cmd
}

// sessionFilter selects authentication sessions; zero fields match all.
type sessionFilter struct {
	method, user, ssid string
	vlans              set.Set[uint16]
}

func (f sessionFilter) match(s *wireless.AuthSession) bool {
	return (f.method == "" || string(s.Kind) == f.method) &&
		(f.user == "" || strings.Contains(strings.ToLower(s.Username), f.user)) &&
		(f.ssid == "" || s.SSID == f.ssid) &&
		(f.vlans.IsEmpty() || s.AuthorizedVLAN > 0 && s.AuthorizedVLAN <= 4094 && f.vlans.Contains(uint16(s.AuthorizedVLAN)))
}

// views keeps controller order and emits 802.1X before MAC on each controller.
func (f sessionFilter) views(snapshots []*wireless.Snapshot) []wireless.SessionView {
	var views []wireless.SessionView
	appendMatches := func(controller wireless.Controller, sessions []wireless.AuthSession) {
		for i := range sessions {
			if f.match(&sessions[i]) {
				views = append(views, wireless.SessionView{Controller: controller, Session: &sessions[i]})
			}
		}
	}
	for _, s := range snapshots {
		appendMatches(s.Controller, s.Dot1X.Facts)
		appendMatches(s.Controller, s.MAC.Facts)
	}
	return views
}

// sessionStats counts sessions by authenticator, domain and authorized
// VLAN, most frequent first.
func sessionStats(views []wireless.SessionView) *table {
	type key struct{ dim, value string }
	counts := map[key]int{}
	for _, v := range views {
		s := v.Session
		counts[key{"type", s.Kind.String()}]++
		counts[key{"domain", dash(s.Domain)}]++
		counts[key{"vlan", intCell(s.AuthorizedVLAN)}]++
		counts[key{"ssid", dash(s.SSID)}]++
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	order := []string{"type", "ssid", "domain", "vlan"}
	slices.SortFunc(keys, func(a, b key) int {
		return cmp.Or(cmp.Compare(slices.Index(order, a.dim), slices.Index(order, b.dim)), cmp.Compare(counts[b], counts[a]), cmp.Compare(a.value, b.value))
	})
	t := newTable(headStats...)
	shown := map[string]int{}
	for _, k := range keys {
		if shown[k.dim]++; shown[k.dim] > statsPerDimension {
			continue
		}
		t.add(statsWords[k.dim], k.value, fmt.Sprint(counts[k]))
	}
	return t
}

// statsPerDimension bounds each statistics dimension to its top values.
const statsPerDimension = 10

func username(v wireless.ClientView) string {
	if s, ok := v.Session(); ok && s.Username != "" {
		return s.Username
	}
	return v.Client.Username
}
