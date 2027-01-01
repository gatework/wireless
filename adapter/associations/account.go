package associations

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/vendors/h3c"
)

// AccountMatch contains only an identity and private observation references.
// A login, even one that looks like an IP or MAC, is never a station selector.
type AccountMatch struct {
	Coverage        wireless.ClientCoverage
	MAC             string
	FirstObservedAt time.Time
	Evidence        []string
	Reason          string
}

// ResolveAccount requires a complete set of selected client tables in one
// collection. A corroborated session can fill a missing username, never
// establish an association on its own. The caller must authorize this read.
func ResolveAccount(ctx context.Context, path, collection, account string, selector device.Selector, expected wireless.ClientScope) (AccountMatch, error) {
	if account == "" || strings.TrimSpace(account) != account || !utf8.ValidString(account) || utf8.RuneCountInString(account) > 128 ||
		strings.IndexFunc(account, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
		return AccountMatch{}, errors.New("invalid wireless account")
	}
	ref := environment.CollectionRef{Module: "wireless", ID: collection}
	out := AccountMatch{Reason: "incomplete_account_scope"}
	err := environment.Read(ctx, path, func(db *sql.DB) error {
		var private bool
		err := db.QueryRowContext(ctx, "SELECT private,metadata.environment FROM metadata JOIN v1_collections ON collection_id=? AND module=?", collection, ref.Module).Scan(&private, &ref.Environment)
		if err != nil {
			return fmt.Errorf("wireless account scope: %w", err)
		}
		if !private {
			return nil
		}
		scope := reader{&Report{CollectionID: collection, Scope: expected}}
		if err := scope.readControllers(ctx, db, selector, true); err != nil {
			return err
		}
		out.Coverage = scope.ClientCoverage()
		if !out.Coverage.Comparable {
			return nil
		}
		var found accountCandidates
		vendor := h3c.New(h3c.Options{})
		for _, c := range scope.Controllers {
			p, err := environment.PinnedMemberInView(ctx, db, ref, c.DeviceKey)
			if err != nil {
				return err
			}
			m := &p.Member
			s := vendor.Stations(ctx, m.Capture)
			source := observations.DecodedSource(m, collection, s.Clients)
			if source == "" || !s.Clients.ObservedAt.Equal(c.ObservedAt) || len(s.Clients.Issues) > 0 {
				return ctx.Err()
			}
			found.observe(ctx, m, s, account, collection, source, expected)
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("wireless account: %w", err)
			}
		}
		match := found.match()
		// Missing peers cannot overturn an observed conflict. They can
		// overturn both a single match and a negative lookup.
		if !out.Coverage.Complete && match.Reason != "ambiguous_account" {
			return nil
		}
		match.Coverage = out.Coverage
		out = match
		return nil
	})
	if err != nil {
		return AccountMatch{}, err
	}
	return out, nil
}

type accountCandidates struct {
	first     time.Time
	mac       wireless.MAC
	conflicts map[wireless.MAC]bool
	ambiguous bool
	refs      []string
}

func (a *accountCandidates) observe(ctx context.Context, m *environment.Member, s *wireless.Snapshot, account, id, source string, scope wireless.ClientScope) {
	a.includeClock(s.Clients.ObservedAt)
	sessions := make(map[wireless.MAC][]*wireless.AuthSession, len(s.Clients.Facts))
	for i := range s.Clients.Facts {
		sessions[s.Clients.Facts[i].MAC] = nil
	}
	verifiedSessions(ctx, id, m, s, sessions)
	// A neighboring session can be close enough to correlate with a client
	// table but still lie outside the requested observation interval.
	for mac, rows := range sessions {
		sessions[mac] = slices.DeleteFunc(rows, func(row *wireless.AuthSession) bool {
			return row.ObservedAt.Before(scope.NotBefore) || !scope.NotAfter.IsZero() && row.ObservedAt.After(scope.NotAfter)
		})
	}
	if a.conflicts == nil {
		a.conflicts = make(map[wireless.MAC]bool)
	}
	seen := make(map[wireless.MAC]bool)
	for i := range s.Clients.Facts {
		if ctx.Err() != nil {
			return
		}
		c := &s.Clients.Facts[i]
		mac := c.MAC
		if seen[mac] {
			a.conflicts[mac] = true
		}
		seen[mac] = true
		if c.Username != "" && c.Username != account {
			a.conflicts[mac] = true
			continue
		}
		st := stationEvidence(*c, sessions[mac], s.Clients.ObservedAt)
		var auth string
		if len(st.Sessions) == 1 {
			if name := st.Sessions[0].Username; name != "" && name != account {
				a.conflicts[mac] = true
				continue
			} else if name == account {
				auth = st.Sessions[0].ObservationID
				a.includeClock(st.Sessions[0].ObservedAt)
			}
		}
		if c.Username == "" && auth == "" {
			continue
		}
		if st.SessionGap != "" || mac.IsZero() || !mac.Unicast() || !a.mac.IsZero() && a.mac != mac {
			a.ambiguous = true
			continue
		}
		a.mac = mac
		a.refs = append(a.refs, source)
		if auth != "" {
			a.refs = append(a.refs, auth)
		}
	}
}

func (a *accountCandidates) match() AccountMatch {
	switch {
	case a.ambiguous || !a.mac.IsZero() && a.conflicts[a.mac]:
		return AccountMatch{Reason: "ambiguous_account"}
	case a.mac.IsZero():
		return AccountMatch{Reason: "account_not_found"}
	default:
		return AccountMatch{MAC: a.mac.String(), FirstObservedAt: a.first, Evidence: a.refs}
	}
}

// A recent publication does not refresh an older controller or session.
func (a *accountCandidates) includeClock(at time.Time) {
	if a.first.IsZero() || at.Before(a.first) {
		a.first = at
	}
}
