package inspect

import (
	"context"
	"errors"
	"io/fs"
	"time"

	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
)

// Redundancy describes AP observations within one authorized collection.
// Objects follows ap.list: confirmed replicas collapse, both sides of a
// role conflict remain visible. RoleConflicts counts pairs, not rows.
// One-sided roles never imply an intended peer, protection loss or failover.
type Redundancy struct {
	Selected      int               `json:"selected"`
	Members       int               `json:"members"`
	Latest        *patrol.Attempt   `json:"latest,omitempty"`
	First         time.Time         `json:"first_observed_at,omitzero"`
	Last          time.Time         `json:"last_observed_at,omitzero"`
	Complete      bool              `json:"complete"`
	Historical    bool              `json:"historical"`
	Stale         bool              `json:"stale"`
	Observations  int               `json:"observations"`
	Objects       int               `json:"objects"`
	Paired        int               `json:"paired"`
	RoleConflicts int               `json:"role_conflicts"`
	SharedIdle    int               `json:"shared_idle"`
	MasterOnly    int               `json:"master_only"`
	BackupOnly    int               `json:"backup_only"`
	Unknown       int               `json:"unknown"`
	Samples       []APPeer          `json:"samples"`
	Expectations  []RedundancyCheck `json:"expectations,omitempty"`
}

// Redundancy uses only saved AP commands. A pinned replay never discovers
// other collections, including when that replay is incomplete.
func (r *Reader) Redundancy(ctx context.Context, q Query) (Page[Redundancy], error) {
	if err := ValidateQuery("redundancy", q); err != nil {
		return Page[Redundancy]{}, err
	}
	p, err := guarded(ctx, r, func(ctx context.Context) (Page[Redundancy], error) {
		return r.redundancy(ctx, q, time.Now())
	})
	if q.CollectionID != "" || !errors.Is(err, fs.ErrNotExist) {
		return p, err
	}
	selected := len(r.current(""))
	if selected == 0 {
		return p, environment.ErrReplayUnavailable
	}
	p, err = newPage[Redundancy](r, q)
	if err != nil {
		return p, err
	}
	p.Scope.Devices = selected
	p.gap("observation_unavailable")
	return p, ctx.Err()
}

func (r *Reader) redundancy(ctx context.Context, q Query, now time.Time) (Page[Redundancy], error) {
	p, err := newPage[Redundancy](r, q)
	if err != nil {
		return p, err
	}
	current := r.current("")
	if len(current) == 0 {
		return p, environment.ErrReplayUnavailable
	}
	row := Redundancy{Selected: len(current), Samples: []APPeer{}}
	var sample *apInventory
	if q.CollectionID != "" {
		row.Historical = true
		sample, err = r.apReference(ctx, q.CollectionID, row.Selected, now)
	} else {
		coverage, runs, readErr := r.patrolContext(ctx, current, patrol.Query{})
		if readErr != nil {
			return p, readErr
		}
		if coverage.Latest == nil {
			p.Scope.Devices = row.Selected
			p.gap("observation_unavailable")
			return p, ctx.Err()
		}
		row.Latest = coverage.Latest
		sample, err = r.selectAPInventory(ctx, runs, row.Selected, now, nil)
	}
	if err != nil {
		return p, err
	}
	switch {
	case sample != nil:
		clocks := patrolClocks{now: now, policy: r.Freshness}
		if err := row.observe(ctx, &p, sample, clocks); err != nil {
			return p, err
		}
	case row.Latest != nil:
		// No eligible header or the latest proof could not be replayed.
		p.Scope.CollectionID, row.Members = row.Latest.ID, row.Latest.Members
		if row.Members < row.Selected {
			p.gap("partial_inventory")
		} else {
			p.gap("observation_unavailable")
		}
	default:
		return p, environment.ErrReplayUnavailable
	}
	p.Scope.Devices = row.Members
	if p.take() {
		if err := r.compareExpectations(ctx, &row, sample, current, p.Gaps); err != nil {
			return p, err
		}
		p.Rows = append(p.Rows, row)
	}
	return p, ctx.Err()
}

// Completeness concerns the recorded sweep. Freshness concerns whether
// even its oldest AP command can support a current observation.
func (row *Redundancy) observe(ctx context.Context, p *Page[Redundancy], sample *apInventory, clocks patrolClocks) error {
	ref := sample.ref
	p.Scope.CollectionID, row.Members = ref.ID, ref.Members
	p.Observations = sample.observations
	for _, gap := range sample.gaps {
		p.gap(gap)
	}
	row.First, row.Last = ref.First, ref.Last
	row.Complete = len(sample.gaps) == 0
	if row.Latest != nil && ref.ID != row.Latest.ID {
		row.Historical = true
		p.gap("latest_incomplete")
	}
	if !row.First.IsZero() {
		if gap := clocks.check(row.First, clocks.policy.TTLOf(aps)); gap != "" {
			row.Historical = true
			row.Stale = gap == "stale_evidence"
			p.gap(gap)
		}
	}
	if !row.Complete {
		return ctx.Err()
	}
	return row.summarize(ctx, sample.list, sample.view)
}
