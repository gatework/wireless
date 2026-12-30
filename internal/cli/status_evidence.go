package cli

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
)

type evidenceGap struct {
	host      netip.Addr
	dim       evidence.Dimension
	at        time.Time
	reason    string
	staleOnly bool
}

// A command timestamp proves neither a complete table nor a successful
// last attempt. Keep the observation separate from the most recent receipt.
func (a *app) evidenceGaps(ctx context.Context, captures []capture.Capture) ([]evidenceGap, error) {
	rows := map[string]workflow.ControllerFreshness{}
	if a.fresh != nil {
		for _, row := range a.fresh.Controllers {
			rows[row.Host] = row
		}
	}
	var gaps []evidenceGap
	vendor := a.cfg.Vendor()
	now := a.env.Now()
	for _, c := range captures {
		if !a.selects(c.Host.String(), sysnameOf(c.Prompt)) {
			continue
		}
		s, err := vendor.DecodeContext(ctx, c)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil || s == nil {
			s = wireless.NewSnapshot(wireless.Controller{Host: c.Host.String()}, time.Time{})
		}
		for _, dim := range wireless.Dimensions() {
			g := evidenceGap{host: c.Host, dim: dim, at: s.ObservedAt(dim)}
			g.describe(s, rows[c.Host.String()], a.cfg.Snapshot != "", now, a.cfg.Cache.Cache())
			if g.reason != "" {
				gaps = append(gaps, g)
			}
		}
	}
	slices.SortStableFunc(gaps, func(x, y evidenceGap) int {
		return cmp.Compare(boolRank(x.staleOnly), boolRank(y.staleOnly))
	})
	return gaps, nil
}

func (g *evidenceGap) describe(s *wireless.Snapshot, row workflow.ControllerFreshness, pinned bool, now time.Time, policy cache.Policy) {
	var reasons []string
	st, _, issues := s.Observed(g.dim)
	if !st.Complete() {
		reasons = append(reasons, firstNonEmpty(statusWords[string(st)], statusMissing))
	}
	if len(issues) > 0 {
		reasons = append(reasons, fmt.Sprintf(statusWarnings, len(issues)))
	}
	if st.Usable() && s.AmbiguousIdentity(g.dim) {
		reasons = append(reasons, statusIdentity)
	}
	for _, d := range row.Evidence {
		if d.Dimension != g.dim {
			continue
		}
		if d.Fallback {
			reasons = append(reasons, statusFallback)
		}
		if !d.Status.Complete() && d.Status != st {
			reasons = append(reasons, fmt.Sprintf(statusAttempt, firstNonEmpty(statusWords[string(d.Status)], statusMissing)))
		}
	}
	if !pinned {
		switch policy.Window(now, g.dim, g.at, cache.Status{}).Reason {
		case "time_unverified":
			reasons = append(reasons, statusClock)
		case "missing":
			if st.Complete() {
				reasons = append(reasons, statusClock)
			}
		case "expired":
			g.staleOnly = len(reasons) == 0
			reasons = append(reasons, statusExpired)
		}
	}
	g.reason = strings.Join(reasons, " / ")
}

func (a *app) showGaps(gaps []evidenceGap) error {
	if len(gaps) == 0 {
		return nil
	}
	t := newTable(headDimensionGaps...)
	expired := 0
	for _, g := range gaps {
		if g.staleOnly {
			expired++
		}
		at := "-"
		if !g.at.IsZero() {
			at = g.at.UTC().Format("01-02 15:04")
		}
		t.add(g.host.String(), string(g.dim), at, g.reason, dimensionImpact[g.dim])
	}
	a.printf(statusGapLine, len(gaps), expired)
	if a.cfg.Snapshot != "" {
		a.printf(statusFixedHint)
	} else {
		for _, g := range gaps {
			d, ok := a.selected[g.host]
			if !ok || d.Mgmt != g.host {
				continue
			}
			a.printf(statusPreview, a.scopedCommand([]string{"ip=" + g.host.String()}, "collect", "--dry-run", "--dimension", string(g.dim)))
			break
		}
	}
	return a.list(t)
}
