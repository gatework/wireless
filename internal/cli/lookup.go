package cli

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless"
)

// lookupScope goes to stdout too: the cache banner on stderr is often absent
// from a copied ticket. The count is coverage, not proof of a complete table.
func (a *app) lookupScope(ix *wireless.Index) {
	if a.json {
		return
	}
	seen := len(ix.Snapshots())
	selected := seen
	if a.fresh != nil {
		selected = max(selected, len(a.fresh.Controllers))
	}
	a.printf(msgLookupScope, seen, selected)
	a.observationSummary(ix)
}

func (a *app) lookupMiss() {
	a.printf(msgLookupMiss, a.nextCommand("status"))
}

// Bare queries already loaded APs and associations. Explain a sole AP using
// precisely that evidence, without fetching BSS or assuming a complete count.
func (a *app) lookupAP(ctx context.Context, ix *wireless.Index, q wireless.Query) error {
	details := ix.FindAPs(q)
	if len(details) != 1 {
		return nil
	}
	d := details[0]
	f := apFilter{peers: apPeers(ix)}
	// Policy evaluation is optional, as in the explicit AP panel. A nil
	// report displays the missing policy instead of an all-clear.
	if reports, err := a.apAlerts(ctx, ix); err == nil {
		f.reports = reports
	}
	history, err := a.apHistoryFor(ctx, ix, map[string]bool{d.Controller.Host: true})
	if err != nil {
		return err
	}
	a.printf(msgAPTitle, d.AP.Name, d.Controller.Label())
	a.explainAP(ix, d, &f, history[d.AP])
	return nil
}

func (a *app) choiceCount(n int) int {
	if a.limit > 0 {
		n = min(n, a.limit)
	}
	return min(n, 3)
}

func (a *app) clientChoices(views []wireless.ClientView, flags ...string) {
	for i, v := range views[:a.choiceCount(len(views))] {
		mac := v.Client.MAC
		if mac.IsZero() || !mac.Unicast() {
			continue
		}
		args := append([]string{"client", mac.H3C()}, flags...)
		if a.verbose {
			args = append(args, "--verbose")
		}
		if args = narrowClient(args, i, views); args != nil {
			a.printf(msgLookupClient, v.Controller.Host, dash(v.Client.APName), a.nextCommand(args...))
		}
	}
}

// --select clauses are alternatives. Adding one could expand the scope, so
// exclude competing controllers instead. A same-AC collision remains ambiguous.
func narrowClient(args []string, index int, views []wireless.ClientView) []string {
	v := views[index]
	for i, other := range views {
		if index == i || other.Client.MAC != v.Client.MAC {
			continue
		}
		ip, err := netip.ParseAddr(other.Controller.Host)
		if err != nil || other.Controller.Host == v.Controller.Host {
			return nil
		}
		args = append(args, "--exclude", "ip="+ip.String())
	}
	return args
}

// AP tunnel roles and peer alerts require both ends. A narrower AP identifier
// may be useful, but never drop the other controller from the comparison.
func (a *app) apChoicesForLookup(views []wireless.APView, flags ...string) {
	shown := make(map[string]bool)
	for i, v := range views[:a.choiceCount(len(views))] {
		target := apTarget(v.AP)
		if target == "" || shown[target] {
			continue
		}
		shown[target] = true
		args := append([]string{"ap", target}, flags...)
		shared := slices.ContainsFunc(views[i+1:], func(other wireless.APView) bool {
			return apTarget(other.AP) == target
		})
		if a.verbose || shared {
			args = append(args, "--verbose")
		}
		if shared {
			a.printf(msgLookupAPGroup, a.nextCommand(args...))
		} else {
			a.printf(msgLookupAP, v.Controller.Host, dash(v.AP.Name), a.nextCommand(args...))
		}
	}
}

func apTarget(ap *wireless.AccessPoint) string {
	switch {
	case !ap.MAC.IsZero() && ap.MAC.Unicast():
		return ap.MAC.H3C()
	case ap.IP.IsValid() && !ap.IP.IsUnspecified():
		return ap.IP.String()
	case strings.TrimSpace(ap.Name) == ap.Name && !strings.HasPrefix(ap.Name, "-") && term.SingleLine(ap.Name) == ap.Name:
		return ap.Name
	}
	return ""
}
