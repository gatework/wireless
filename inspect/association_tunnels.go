package inspect

import (
	"context"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

// Keep the original controller order for paging. Each private sweep retains
// its table receipt and just the stations needed for matching and projection.
type associationCandidates struct {
	members []*sweep
	// An exact IP list needs no other station details, but a third claim
	// with a different address must still rule out that MAC's pairing.
	target    wireless.Query
	competing map[wireless.MAC]bool
}

// A repeated MAC downgrades the join key in sweep.check, not the receipt
// for the observed rows. Missing receipts and partial decodes stay hidden.
func (s *sweep) observedClients() bool {
	return s.refs[clients].ID != "" && s.snapshot.Clients.Status.Complete()
}

func (a *associationCandidates) add(ctx context.Context, s *sweep, matches map[wireless.MAC]bool) error {
	if !s.observedClients() {
		return nil
	}
	var rows []wireless.Client
	_, byIP := a.target.Addr()
	if matches == nil && !byIP {
		// The list operation owns the entire decoded slice. Compact it in
		// place so no second station table is allocated for that controller.
		rows = s.snapshot.Clients.Facts[:0]
	}
	for i := range s.snapshot.Clients.Facts {
		if err := ctx.Err(); err != nil {
			return err
		}
		c := &s.snapshot.Clients.Facts[i]
		if matches != nil && !matches[c.MAC] {
			continue
		}
		if byIP && !a.target.MatchClient(*c) {
			if a.competing != nil {
				a.competing[c.MAC] = true
			}
			continue
		}
		rows = append(rows, associationCandidate(c))
	}
	s.snapshot.Clients.Facts = rows
	if !s.verified(clients) || s.refs[clients].Source != cache.SourceCollected {
		// Reused or ambiguous observations cannot prove a pair.
		s.snapshot.Clients.Status = evidence.StatusPartial
	}
	a.members = append(a.members, s)
	return nil
}

// Preserve all normalized fields for ReconcileTunnels. A short substring
// can otherwise keep the entire raw capture alive between controller reads.
func associationCandidate(c *wireless.Client) wireless.Client {
	row := *c
	row.Extra = nil
	row.APName = strings.Clone(c.APName)
	row.SSID = strings.Clone(c.SSID)
	row.Username = strings.Clone(c.Username)
	row.AKM = strings.Clone(c.AKM)
	row.UserAuth = strings.Clone(c.UserAuth)
	row.Security = strings.Clone(c.Security)
	row.Cipher = strings.Clone(c.Cipher)
	row.Mode = strings.Clone(c.Mode)
	row.Bandwidth = strings.Clone(c.Bandwidth)
	row.Roam = strings.Clone(c.Roam)
	return row
}

func (a *associationCandidates) crossControllerMatch() bool {
	if len(a.members) < 2 {
		return false
	}
	seen := make(map[wireless.MAC]*sweep)
	for _, s := range a.members {
		if !s.snapshot.Clients.Status.Complete() {
			continue
		}
		for i := range s.snapshot.Clients.Facts {
			mac := s.snapshot.Clients.Facts[i].MAC
			if a.competing[mac] {
				continue
			}
			if previous := seen[mac]; previous != nil && previous != s {
				return true
			}
			seen[mac] = s
		}
	}
	return false
}

// An AP claim from a third controller can disprove a pair even when that
// controller has no matching station. Stay within the original authorized
// members and collection. Optional evidence never replaces a client receipt.
func (r *Reader) associationBackups(ctx context.Context, id string, a *associationCandidates) (map[wireless.MAC]*sweep, error) {
	snapshots := make([]*wireless.Snapshot, 0, len(a.members))
	for _, s := range a.members {
		// As in ap.list, count competing identities from reused tables.
		// retainAPIdentity prevents those tables from proving a pair.
		ap, err := r.load(ctx, id, s.key, []evidence.Dimension{aps}, allowReuse)
		if err != nil {
			return nil, err
		}
		ap.retainAPIdentity()
		s.snapshot.AccessPoints = ap.snapshot.AccessPoints
		s.refs[aps] = ap.refs[aps]
		snapshots = append(snapshots, s.snapshot)
	}
	view := wireless.ReconcileTunnels(snapshots)
	backups := make(map[wireless.MAC]*sweep, view.Totals().ClientReplicas)
	for _, s := range a.members {
		for i := range s.snapshot.Clients.Facts {
			c := &s.snapshot.Clients.Facts[i]
			if view.ClientReplica(c) && !a.competing[c.MAC] {
				backups[c.MAC] = s
			}
		}
	}
	return backups, ctx.Err()
}

func (r *Reader) pageClients(ctx context.Context, p *Page[Client], a *associationCandidates, q Query) error {
	var backups map[wireless.MAC]*sweep
	// A complete table with a decode warning still contributes competing
	// claims. ReconcileTunnels rejects the affected pair. Leave the warning
	// on the page without disabling unrelated, independently verified pairs.
	incomplete := slices.ContainsFunc(p.Gaps, func(gap string) bool { return gap != "decode_warning_"+string(clients) })
	if !incomplete && a.crossControllerMatch() {
		var err error
		backups, err = r.associationBackups(ctx, p.Scope.CollectionID, a)
		if err != nil {
			return err
		}
	}
	for _, s := range a.members {
		if err := s.appendClients(ctx, p, q, a.target, backups); err != nil {
			return err
		}
	}
	return ctx.Err()
}
