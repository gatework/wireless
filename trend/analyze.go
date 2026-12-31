package trend

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gatework/wireless"
)

// Sample is a single controller member. Replayed or failed dimensions have
// no observation timestamp. Only fresh co-collected tables may be joined.
type Sample struct {
	Collection, Controller, DeviceKey, Site string
	ClientsAt, APsAt                        time.Time
	Snapshot                                *wireless.Snapshot
	Attempt                                 time.Time
	Failure                                 string
	// ClientGap marks a failed client poll. AP-only rounds and reused
	// client evidence do not interrupt a station track.
	ClientGap bool
}

type key struct{ controller, name string }
type series struct {
	totals counters
	hours  map[time.Time]*counters
}
type period struct {
	Coverage
	batches  map[string]bool
	devices  map[string]observed
	data     map[key]*series
	tracks   map[wireless.MAC]station
	pending  map[wireless.MAC]int
	partial  map[wireless.MAC]bool
	arrivals []sighting
	batch    string
	sampled  map[string]bool
	expected []string
	gap      bool
}

type observed struct{ clients, aps bool }

func newPeriod(end time.Time, window time.Duration) *period {
	return &period{
		Start: end.Add(-window), End: end,
		batches: make(map[string]bool), devices: make(map[string]observed),
		data: make(map[key]*series), tracks: make(map[wireless.MAC]station),
		pending: make(map[wireless.MAC]int), sampled: make(map[string]bool),
	}
}

// Analyzer folds samples in collection order without retaining command
// output, decoded snapshots or a history of unchanged station positions.
type Analyzer struct {
	opts              Options
	current, previous *period
	identities        map[string]string
}

// New validates the comparison and freezes its scoring model before reading
// history. Both periods must use the same curves, weights and limits.
func New(opts Options) (*Analyzer, error) {
	if opts.Window <= 0 || opts.End.IsZero() || opts.Top < 0 {
		return nil, errors.New("trend: invalid time window or top")
	}
	switch opts.GroupBy {
	case BySite, ByAP, BySSID:
	default:
		return nil, errors.New("trend: group-by must be site, ssid or ap")
	}
	if err := opts.Quality.Validate(); err != nil {
		return nil, err
	}
	if err := opts.Roaming.Validate(); err != nil {
		return nil, err
	}
	opts.Quality = opts.Quality.Clone()
	end := opts.End.UTC()
	return &Analyzer{opts: opts, current: newPeriod(end, opts.Window), previous: newPeriod(end.Add(-opts.Window), opts.Window),
		identities: make(map[string]string)}, nil
}

// NewScoped checks station movement against the caller's selected ACs
// in each sweep. It never infers absent clients from AP-only observations.
func NewScoped(opts Options, controllers []string) (*Analyzer, error) {
	a, err := New(opts)
	if err != nil {
		return nil, err
	}
	a.current.expected = slices.Clone(controllers)
	a.previous.expected = a.current.expected
	return a, nil
}

// Add consumes a verified member without cross-controller reconciliation.
// Members of the same collection must be adjacent. Use AddBatch when a
// collection includes potential master and backup AP tunnels.
func (a *Analyzer) Add(ctx context.Context, s Sample) error {
	if err := a.add(ctx, sampleView{Sample: s}); err != nil {
		return err
	}
	if s.Snapshot == nil || s.Snapshot.HasFullClientTable() || len(s.Snapshot.Clients.Facts) == 0 {
		return nil
	}
	return a.rememberPartial(ctx, s)
}

// Report finalizes both periods. Completeness is evaluated before top-N.
func (a *Analyzer) Report(expected []string) Report {
	r, _ := a.ReportContext(context.Background(), expected)
	return r
}

// ReportContext finalizes both periods and honors cancellation while folding
// the last batch and building hourly output.
func (a *Analyzer) ReportContext(ctx context.Context, expected []string) (Report, error) {
	keys := map[key]bool{}
	for _, p := range []*period{a.previous, a.current} {
		if err := p.flush(ctx, a.opts.Roaming); err != nil {
			return Report{}, err
		}
		for k := range p.data {
			keys[k] = true
		}
	}
	r := Report{GroupBy: a.opts.GroupBy, Total: len(keys), Groups: make([]Group, 0, len(keys)), Current: a.current.coverage(expected), Previous: a.previous.coverage(expected)}
	// A never-sampled controller could have held the same station anywhere
	// in this window. Keep measured capacity and suppress inferred mobility.
	infer := func(p *period) bool {
		return !slices.ContainsFunc(expected, func(id string) bool { return !p.devices[id].clients })
	}
	previous, current := infer(a.previous), infer(a.current)
	r.Incomplete = r.Total == 0 || len(r.Current.Reasons)+len(r.Previous.Reasons) > 0
	for k := range keys {
		if err := ctx.Err(); err != nil {
			return Report{}, err
		}
		g := Group{Name: k.name, Controller: k.controller, Unknown: k.name == ""}
		g.Previous = a.previous.read(k, previous)
		g.Current = a.current.read(k, current)
		g.Change = change(g.Current, g.Previous)
		r.Incomplete = r.Incomplete || len(g.Previous.Reasons)+len(g.Current.Reasons) > 0
		r.Groups = append(r.Groups, g)
	}
	rank(r.Groups)
	if a.opts.Top > 0 && r.Total > a.opts.Top {
		r.Groups = slices.Clone(r.Groups[:a.opts.Top])
	}
	// Omitted groups still affect completeness but need no hourly report.
	for i := range r.Groups {
		if err := a.previous.hourly(ctx, &r.Groups[i], previous); err != nil {
			return Report{}, err
		}
		if err := a.current.hourly(ctx, &r.Groups[i], current); err != nil {
			return Report{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	return r, nil
}

func (a *Analyzer) add(ctx context.Context, s sampleView) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cp, rp := a.period(s.ClientsAt), a.period(s.APsAt)
	fp := a.period(s.Attempt)
	if cp != nil || rp != nil || fp != nil && s.ClientGap {
		if err := a.checkIdentity(s.Sample); err != nil {
			return err
		}
	}
	if fp != nil && s.Failure != "" {
		fp.note(s.Failure)
		fp.Skipped++
	}
	if fp != nil && s.ClientGap {
		if err := fp.begin(ctx, s.Collection, a.opts.Roaming); err != nil {
			return err
		}
		fp.gap = true
	}
	if cp == nil && rp == nil {
		return nil
	}
	if s.Snapshot == nil {
		return errors.New("trend: missing sample identity")
	}
	return a.measure(ctx, s, cp, rp)
}

// A table timestamp alone cannot establish complete coverage. Only pair
// complete measurements in the same period, even for direct API callers.
func (a *Analyzer) measure(ctx context.Context, s sampleView, cp, rp *period) error {
	if cp != nil {
		if err := cp.begin(ctx, s.Collection, a.opts.Roaming); err != nil {
			return err
		}
		if !s.Snapshot.HasFullClientTable() {
			cp.note("incomplete_clients")
			cp.gap = true
			cp = nil
		}
	}
	if rp != nil && !s.Snapshot.AccessPoints.Status.Complete() {
		rp.note("incomplete_aps")
		rp = nil
	}
	// Even within one period the two polls can be too far apart to join.
	paired := cp != nil && cp == rp && wireless.SessionTimeVerified(s.ClientsAt, s.APsAt)
	if cp != nil && cp == rp && !paired {
		cp.note("observation_time_mismatch")
	}
	var loads radioLoads
	if cp != nil {
		cp.record(s.Sample, s.ClientsAt, true)
		cp.sampled[s.Controller] = true
		var err error
		loads, err = a.clients(ctx, cp, s, paired)
		if err != nil {
			return err
		}
	}
	if rp != nil {
		rp.record(s.Sample, s.APsAt, false)
		if a.opts.GroupBy != BySSID {
			if !paired {
				loads = nil
			}
			return a.radios(ctx, rp, s, loads)
		}
	}
	return ctx.Err()
}

func (a *Analyzer) checkIdentity(s Sample) error {
	if s.Controller == "" || s.Collection == "" {
		return errors.New("trend: missing sample identity")
	}
	// Reports use the inventory ID for grouping, so combining keys would
	// silently compare different management addresses, platforms or views.
	if s.DeviceKey != "" {
		if prev := a.identities[s.Controller]; prev != "" && prev != s.DeviceKey {
			return errors.New("trend: conflicting controller identities, narrow the selected devices or time window")
		}
		a.identities[s.Controller] = s.DeviceKey
	}
	return nil
}

func (a *Analyzer) period(at time.Time) *period {
	switch {
	case at.IsZero() || at.Before(a.previous.Start) || !at.Before(a.current.End):
		return nil
	case at.Before(a.current.Start):
		return a.previous
	default:
		return a.current
	}
}

func (a *Analyzer) group(s Sample, ap, group, ssid string) key {
	switch a.opts.GroupBy {
	case BySSID:
		return key{name: ssid}
	case ByAP:
		return key{controller: s.Controller, name: ap}
	case BySite:
		return key{name: site(a.opts.Sites, s, group)}
	}
	return key{}
}

func site(sites Sites, s Sample, group string) string {
	if name := sites.names[location{s.Controller, group}]; name != "" {
		return name
	}
	return s.Site
}

func (p *period) note(reason string) {
	if !slices.Contains(p.Reasons, reason) {
		p.Reasons = append(p.Reasons, reason)
	}
}

func (p *period) record(s Sample, at time.Time, clients bool) {
	p.batches[s.Collection] = true
	d := p.devices[s.Controller]
	if clients {
		d.clients = true
		p.ClientSamples++
	} else {
		d.aps = true
		p.APSamples++
	}
	p.devices[s.Controller] = d
	if p.First.IsZero() || at.Before(p.First) {
		p.First = at.UTC()
	}
	if at.After(p.Last) {
		p.Last = at.UTC()
	}
}

func (p *period) at(k key, at time.Time) [2]*counters {
	seriesForGroup := p.data[k]
	if seriesForGroup == nil {
		seriesForGroup = &series{hours: map[time.Time]*counters{}}
		// AP and SSID names can be substrings of an entire command reply.
		k.name = strings.Clone(k.name)
		p.data[k] = seriesForGroup
	}
	hour := p.Start.Add(at.Sub(p.Start).Truncate(time.Hour))
	if seriesForGroup.hours[hour] == nil {
		seriesForGroup.hours[hour] = &counters{}
	}
	return [2]*counters{&seriesForGroup.totals, seriesForGroup.hours[hour]}
}

func (p *period) coverage(expected []string) Coverage {
	c := p.Coverage
	c.Reasons = slices.Clone(c.Reasons)
	c.Controllers = slices.AppendSeq([]string{}, maps.Keys(p.devices))
	slices.Sort(c.Controllers)
	c.Collections = slices.AppendSeq([]string{}, maps.Keys(p.batches))
	slices.Sort(c.Collections)
	for _, id := range expected {
		if _, ok := p.devices[id]; !ok {
			c.MissingControllers = append(c.MissingControllers, id)
		}
	}
	slices.Sort(c.MissingControllers)
	if len(c.MissingControllers) > 0 {
		c.Reasons = append(c.Reasons, "missing_controller")
	}
	if c.ClientSamples == 0 {
		c.Reasons = append(c.Reasons, "no_client_samples")
	}
	if c.APSamples == 0 {
		c.Reasons = append(c.Reasons, "no_ap_samples")
	}
	// Counts across a fleet cannot compensate for a controller that never
	// contributed one of the two tables.
	var missingClients, missingAPs bool
	for _, d := range p.devices {
		missingClients = missingClients || !d.clients
		missingAPs = missingAPs || !d.aps
	}
	if c.ClientSamples > 0 && missingClients && !slices.Contains(c.Reasons, "incomplete_clients") {
		c.Reasons = append(c.Reasons, "incomplete_clients")
	}
	if c.APSamples > 0 && missingAPs && !slices.Contains(c.Reasons, "incomplete_aps") {
		c.Reasons = append(c.Reasons, "incomplete_aps")
	}
	return c
}

func (p *period) read(k key, infer bool) Metrics {
	s := p.data[k]
	if s == nil {
		return Metrics{Reasons: []string{"no_samples"}}
	}
	return s.totals.metrics(infer)
}

func (p *period) hourly(ctx context.Context, g *Group, infer bool) error {
	s := p.data[key{g.Controller, g.Name}]
	if s == nil {
		return nil
	}
	g.Hourly = slices.Grow(g.Hourly, len(s.hours))
	for _, at := range slices.SortedFunc(maps.Keys(s.hours), time.Time.Compare) {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := at.Add(time.Hour)
		if end.After(p.End) {
			end = p.End
		}
		g.Hourly = append(g.Hourly, Bucket{Start: at, End: end, Metrics: s.hours[at].metrics(infer)})
	}
	return nil
}
