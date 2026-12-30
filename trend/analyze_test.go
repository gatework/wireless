package trend_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/trend"
)

var end = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

func analyzer(t *testing.T, group trend.GroupBy, sites ...trend.SiteMapping) *trend.Analyzer {
	t.Helper()
	names, err := trend.NewSites(sites)
	if err != nil {
		t.Fatal(err)
	}
	profile := quality.DefaultProfile()
	profile.BusyClients = 2
	a, err := trend.New(trend.Options{End: end, Window: 2 * time.Hour, GroupBy: group, Sites: names, Quality: profile, Roaming: roam.DefaultParams()})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func sample(at time.Time, controller, ap string, rssi, usage int) trend.Sample {
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	second, _ := wireless.ParseMAC("0200-5e10-0002")
	s := wireless.NewSnapshot(wireless.Controller{Host: controller}, at)
	s.Clients.ObservedAt, s.AccessPoints.ObservedAt = at, at
	s.Clients.Status, s.AccessPoints.Status = evidence.StatusComplete, evidence.StatusComplete
	s.Clients.Facts = []wireless.Client{
		{MAC: mac, SSID: "staff", APName: ap, RadioID: 1, RSSI: rssi},
		{MAC: second, SSID: "staff", APName: ap, RadioID: 1},
	}
	s.AccessPoints.Facts = []wireless.AccessPoint{{Name: ap, Group: "office", State: wireless.APRun, Radios: []wireless.Radio{{Up: true, ID: 1, Usage: usage}}}}
	return trend.Sample{Collection: at.String(), Controller: controller, Site: "central", Snapshot: s, ClientsAt: at, APsAt: at, Attempt: at}
}

func add(t *testing.T, a *trend.Analyzer, s trend.Sample) {
	t.Helper()
	if err := a.Add(t.Context(), s); err != nil {
		t.Fatal(err)
	}
}

func TestNewFreezesScoringModel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(quality.Profile)
	}{
		{"curve", func(p quality.Profile) { p.Signal[2].Score = 10 }},
		{"weight", func(p quality.Profile) { p.Weights[quality.FactorSignal] = 4 }},
		{"slack", func(p quality.Profile) { p.Slack[quality.FactorSignal] = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := trend.Options{
				End: end, Window: 2 * time.Hour, GroupBy: trend.BySite,
				Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams(),
			}
			a, err := trend.New(opts)
			if err != nil {
				t.Fatal(err)
			}
			add(t, a, sample(end.Add(-3*time.Hour), "ac1", "one", 20, 10))
			tc.edit(opts.Quality)
			add(t, a, sample(end.Add(-time.Hour), "ac1", "one", 20, 10))
			g := a.Report(nil).Groups[0]
			if g.Change.MeanQuality == nil {
				t.Fatal("missing comparison for two complete samples")
			}
			if *g.Change.MeanQuality != 0 {
				t.Fatalf("equal inputs scored differently: %v -> %v", *g.Previous.MeanQuality, *g.Current.MeanQuality)
			}
		})
	}
}

func TestAdjacentWindowsAndSharedRadios(t *testing.T) {
	t.Parallel()
	a := analyzer(t, trend.BySSID)
	start := end.Add(-2 * time.Hour)
	for _, at := range []time.Time{start.Add(-2 * time.Hour), start.Add(-119 * time.Minute)} {
		add(t, a, sample(at, "ac1", "one", 30, 0))
	}
	for i, ap := range []string{"one", "two", "one"} {
		add(t, a, sample(start.Add(time.Duration(i)*time.Minute), "ac1", ap, 19, 70))
	}
	add(t, a, sample(end, "ac1", "one", 30, 0))
	r := a.Report([]string{"ac1"})
	if r.Incomplete || r.Current.ClientSamples != 3 || r.Previous.ClientSamples != 2 || len(r.Groups) != 1 {
		t.Fatalf("coverage: %+v", r)
	}
	g := r.Groups[0]
	m := g.Current
	if len(g.Hourly) != 2 || m.Stations != 6 || m.RSSISamples != 3 || m.Scored != 3 || *m.Peak != 2 || *m.P95 != 2 || *m.WeakPercent != 100 || *g.Change.Weak != 100 {
		t.Fatalf("client metrics: %+v", g)
	}
	if m.Measured != 3 || m.Busy != 3 || m.Congested != 3 || *g.Change.Busy != 100 || *g.Previous.BusyPercent != 0 {
		t.Fatalf("radio metrics: %+v", g)
	}
	if m.Roams != 4 || m.InterAC != 0 || m.PingPong != 2 || m.RoamRate == nil || *m.RoamRate != 6000 {
		t.Fatalf("roaming: %+v", m)
	}
}

func TestSitesAndMissingEvidence(t *testing.T) {
	t.Parallel()
	a := analyzer(t, trend.BySite, trend.SiteMapping{Controller: "ac1", APGroup: "office", Site: "east"})
	at := end.Add(-time.Hour)
	add(t, a, sample(at, "ac1", "one", 20, 0))
	add(t, a, sample(at, "ac2", "one", 30, 0))
	s := sample(at, "ac3", "one", 0, 0)
	s.Site = ""
	s.APsAt = time.Time{}
	add(t, a, s)
	r := a.Report([]string{"ac1", "ac2", "ac3", "ac4"})
	if !r.Incomplete || r.Total != 3 || !slices.Equal(r.Current.MissingControllers, []string{"ac4"}) || len(r.Current.Collections) != 1 {
		t.Fatalf("coverage: %+v", r)
	}
	var names []string
	for _, g := range r.Groups {
		names = append(names, g.Name)
		if g.Change.Weak != nil || g.Current.RoamRate != nil {
			t.Fatal("inferred change or mobility")
		}
		if g.Unknown && (g.Current.BusyPercent != nil || g.Current.WeakPercent != nil || len(g.Current.Reasons) == 0) {
			t.Fatal("missing measurements became zero")
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"", "central", "east"}) {
		t.Fatal(names)
	}
}

func TestBatchCapacityAndMobilityGaps(t *testing.T) {
	t.Parallel()
	a := analyzer(t, trend.BySite)
	at := end.Add(-time.Hour)
	add(t, a, sample(at, "ac1", "one", 20, 0))
	add(t, a, sample(at, "ac2", "two", 30, 0))
	add(t, a, sample(at.Add(time.Minute), "ac1", "one", 30, 0))
	add(t, a, sample(at.Add(30*time.Minute), "ac2", "one", 30, 0))
	r := a.Report(nil)
	m := r.Groups[0].Current
	if m.Samples != 3 || *m.Peak != 4 || m.RoamRate != nil || m.InterAC != 0 || !slices.Contains(r.Current.Reasons, "ambiguous_station") {
		t.Fatalf("invented transition: %+v", r)
	}
}

func TestAPNamesAreLocalAndCancellation(t *testing.T) {
	t.Parallel()
	a := analyzer(t, trend.ByAP)
	at := end.Add(-time.Hour)
	add(t, a, sample(at, "ac1", "one", 25, 0))
	add(t, a, sample(at.Add(time.Minute), "ac2", "one", 30, 0))
	r := a.Report(nil)
	if r.Total != 2 || r.Groups[1].Controller != "ac2" || r.Groups[1].Current.InterAC != 2 {
		t.Fatal(r)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := a.Add(ctx, sample(at, "ac1", "one", 25, 0)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestMissingAssociationBreaksContinuity(t *testing.T) {
	t.Parallel()
	a := analyzer(t, trend.BySite)
	at := end.Add(-time.Hour)
	add(t, a, sample(at, "ac1", "one", 25, 50))
	missing := sample(at.Add(time.Minute), "ac1", "one", 25, 50)
	missing.Snapshot.Clients.Facts = nil
	add(t, a, missing)
	add(t, a, sample(at.Add(2*time.Minute), "ac1", "two", 25, 50))
	r := a.Report(nil)
	m := r.Groups[0].Current
	if m.StationHours != 0 || m.Roams != 0 || m.RoamRate != nil || r.Previous.Controllers == nil || r.Previous.Collections == nil {
		t.Fatalf("gap became a roam or invalid empty coverage: %+v", r)
	}
}

func TestControllerIdentityAcrossCollections(t *testing.T) {
	t.Parallel()
	at := end.Add(-time.Hour)
	a := analyzer(t, trend.ByAP)
	prev := sample(at.Add(-2*time.Hour), "ac1", "lobby", 25, 50)
	prev.DeviceKey = "original"
	add(t, a, prev)
	next := sample(at, "ac1", "lobby", 25, 50)
	next.DeviceKey = "other-view"
	if err := a.Add(t.Context(), next); err == nil {
		t.Error("mixed two device keys under one controller ID")
	}

	a = analyzer(t, trend.BySite)
	add(t, a, next)
	replaced := sample(at.Add(time.Minute), "ac2", "office", 25, 50)
	replaced.DeviceKey = "replacement"
	replaced.Snapshot.Controller.Host = next.Snapshot.Controller.Host
	add(t, a, replaced)
	m := a.Report(nil).Groups[0].Current
	if m.Roams != 0 || m.InterAC != 0 || m.StationHours != 0 {
		t.Fatalf("management address reuse became a transition: %+v", m)
	}
}

func TestControllerCoverageDoesNotBorrowAnotherTable(t *testing.T) {
	t.Parallel()
	a := analyzer(t, trend.BySite)
	for _, at := range []time.Time{end.Add(-3 * time.Hour), end.Add(-time.Hour)} {
		for i := range 2 {
			s := sample(at.Add(time.Duration(i)*time.Minute), "ac1", "lobby", 25, 70)
			add(t, a, s)
			onlyAP := sample(s.Attempt, "ac2", "lobby", 25, 70)
			onlyAP.ClientsAt = time.Time{}
			add(t, a, onlyAP)
		}
	}
	r := a.Report([]string{"ac1", "ac2"})
	if !r.Incomplete || !slices.Contains(r.Current.Reasons, "incomplete_clients") ||
		r.Groups[0].Current.Measured != 4 || r.Groups[0].Current.LoadSamples != 2 {
		t.Fatalf("AP-only controller acquired a fictitious client sample: %+v", r)
	}
}

func TestReportContextHonorsCancellationAndTop(t *testing.T) {
	t.Parallel()
	a, err := trend.New(trend.Options{End: end, Window: 2 * time.Hour, GroupBy: trend.ByAP, Top: 1,
		Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()})
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{end.Add(-3 * time.Hour), end.Add(-time.Hour)} {
		add(t, a, sample(at, "ac1", "visible", 25, 70))
		add(t, a, sample(at.Add(time.Minute), "ac1", "visible", 25, 70))
	}
	add(t, a, sample(end.Add(-10*time.Minute), "ac1", "hidden", 25, 70))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.ReportContext(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	r, err := a.ReportContext(t.Context(), nil)
	if err != nil || r.Total != 2 || len(r.Groups) != 1 || r.Groups[0].Name != "visible" ||
		len(r.Groups[0].Hourly) != 2 || !r.Incomplete {
		t.Fatalf("top omitted incomplete history: %+v, err %v", r, err)
	}
}

func TestReplacedAPDoesNotInheritLoad(t *testing.T) {
	t.Parallel()
	a := analyzer(t, trend.ByAP)
	s := sample(end.Add(-time.Minute), "ac1", "ap", 30, 90)
	s.Snapshot.AccessPoints.Facts[0].ID = 42
	for i := range s.Snapshot.Clients.Facts {
		s.Snapshot.Clients.Facts[i].APID = 41
	}
	ix := wireless.NewIndex(s.Snapshot)
	for v := range ix.Clients() {
		if !v.APConflict || v.AP != nil || v.Radio != nil || v.RadioLoad.Clients != 0 {
			t.Fatalf("incorrect AP binding: %+v", v)
		}
	}
	for ap := range ix.AccessPoints() {
		if !ap.APConflict || ap.Clients != 0 {
			t.Fatalf("incorrect count: %+v", ap)
		}
	}
	add(t, a, s)
	r := a.Report([]string{"ac1"})
	if len(r.Groups) != 1 || r.Groups[0].Current.Stations != 0 || r.Groups[0].Current.LoadSamples != 0 || r.Groups[0].Current.Measured != 1 || !slices.Contains(r.Current.Reasons, "ambiguous_ap") {
		t.Fatalf("cross-AP metrics: %+v", r)
	}
}

func TestBatchFailurePreventsMovementThroughAnotherController(t *testing.T) {
	t.Parallel()
	for _, failFirst := range []bool{false, true} {
		a := analyzer(t, trend.BySite)
		at := end.Add(-time.Hour)
		add(t, a, sample(at, "ac1", "one", 25, 50))
		move := sample(at.Add(time.Minute), "ac1", "two", 25, 50)
		failed := trend.Sample{Collection: move.Collection, Controller: "ac2", Attempt: move.Attempt, Failure: "collection_failed", ClientGap: true}
		if failFirst {
			add(t, a, failed)
		}
		add(t, a, move)
		if !failFirst {
			add(t, a, failed)
		}
		add(t, a, sample(at.Add(2*time.Minute), "ac1", "three", 25, 50))
		r := a.Report(nil)
		m := r.Groups[0].Current
		if !r.Incomplete || m.Stations != 6 || m.Roams != 0 || m.StationHours != 0 {
			t.Fatalf("partial batch produced movement or lost measurements: %+v", m)
		}
	}
}

func TestPairOnlyTimelyRadioLoad(t *testing.T) {
	t.Parallel()
	for _, by := range []trend.GroupBy{trend.ByAP, trend.BySite, trend.BySSID} {
		for _, delta := range []time.Duration{-99 * time.Minute, -30 * time.Minute, 30 * time.Minute, 30*time.Minute + time.Nanosecond, 99 * time.Minute} {
			a := analyzer(t, by)
			at := end.Add(-100 * time.Minute)
			if delta < 0 {
				at = end.Add(-time.Minute)
			}
			s := sample(at, "ac1", "office", 22, 90)
			s.APsAt = at.Add(delta)
			s.Snapshot.AccessPoints.ObservedAt = s.APsAt
			add(t, a, s)
			r := a.Report(nil)
			if len(r.Groups) != 1 || r.Current.APSamples != 1 || r.Current.ClientSamples != 1 || r.Groups[0].Current.Stations != 2 {
				t.Fatalf("%s offset=%v lost independent facts: %+v", by, delta, r)
			}
			m := r.Groups[0].Current
			stale := delta.Abs() > 30*time.Minute
			if stale != slices.Contains(r.Current.Reasons, "observation_time_mismatch") {
				t.Errorf("%s offset=%v reasons=%v", by, delta, r.Current.Reasons)
			}
			if !stale {
				if m.LoadSamples != 1 || m.CongestedPercent == nil || *m.CongestedPercent != 100 {
					t.Errorf("%s offset=%v timely load lost: %+v", by, delta, m)
				}
				continue
			}
			if m.LoadSamples != 0 || m.CongestedPercent != nil || m.Congested != 0 || (m.Measured > 0) != (by != trend.BySSID) {
				t.Errorf("%s offset=%v stale radio join: %+v", by, delta, m)
			}
		}
	}
}

func TestTrendResumesAfterMissingPoll(t *testing.T) {
	t.Parallel()
	a := analyzer(t, trend.BySite)
	for i, ap := range []string{"X", "", "A", "B", "A"} {
		s := sample(end.Add(time.Minute*time.Duration(i-6)), "ac1", ap, 20, 90)
		if ap == "" {
			s.ClientsAt, s.APsAt = time.Time{}, time.Time{}
			s.ClientGap, s.Failure = true, "collection_failed"
		}
		add(t, a, s)
	}
	r := a.Report(nil)
	m := r.Groups[0].Current
	if r.Current.Skipped != 1 || !slices.Contains(r.Current.Reasons, "collection_failed") || m.Roams != 4 || m.PingPong != 2 {
		t.Fatalf("missing poll should separate the fresh segment: %+v", r)
	}
}

func TestCompetingClaimOnReplacedAPBreaksMobility(t *testing.T) {
	t.Parallel()
	at := end.Add(-time.Hour)
	suspect := sample(at.Add(time.Minute), "ac1", "lobby", 30, 10)
	suspect.Snapshot.AccessPoints.Facts[0].ID = 42
	for i := range suspect.Snapshot.Clients.Facts {
		suspect.Snapshot.Clients.Facts[i].APID = 41
	}
	other := sample(suspect.Attempt, "ac2", "lobby", 30, 10)
	for _, group := range []trend.GroupBy{trend.ByAP, trend.BySSID, trend.BySite} {
		for _, batch := range [][]trend.Sample{{suspect, other}, {other, suspect}} {
			a := analyzer(t, group)
			add(t, a, sample(at, "ac1", "lobby", 30, 10))
			for _, s := range batch {
				add(t, a, s)
			}
			add(t, a, sample(at.Add(2*time.Minute), "ac1", "lobby", 30, 10))
			r := a.Report(nil)
			if !slices.Contains(r.Current.Reasons, "ambiguous_ap") || !slices.Contains(r.Current.Reasons, "ambiguous_station") {
				t.Errorf("%v missed ambiguous claims: %v", group, r.Current.Reasons)
			}
			for _, g := range r.Groups {
				if g.Current.InterAC > 0 || g.Current.PingPong > 0 || g.Current.StationHours != 0 {
					t.Errorf("%v %s: mobile=%d, ping-pong=%d, hours=%v", group, g.Name, g.Current.InterAC, g.Current.PingPong, g.Current.StationHours)
				}
			}
			r.Current.Reasons[0] = "changed"
			if slices.Contains(a.Report(nil).Current.Reasons, "changed") {
				t.Error("report aliases analyzer")
			}
		}
	}
}

func TestAmbiguousInventoryDoesNotMultiplyMeasurements(t *testing.T) {
	t.Parallel()
	for _, paired := range []bool{true, false} {
		a := analyzer(t, trend.BySite)
		s := sample(end.Add(-time.Minute), "ac1", "shared", 30, 80)
		if !paired {
			s.ClientsAt = time.Time{}
		}
		ap := s.Snapshot.AccessPoints.Facts[0]
		s.Snapshot.AccessPoints.Facts = append(s.Snapshot.AccessPoints.Facts, ap,
			wireless.AccessPoint{Name: "repeated", Radios: []wireless.Radio{{ID: 1, Up: true, Usage: 82}, {ID: 1, Up: true, Usage: 84}}},
			wireless.AccessPoint{Name: "distinct", State: wireless.APRun, Radios: []wireless.Radio{{ID: 1, Up: true, Usage: 20}}})
		add(t, a, s)
		r := a.Report(nil)
		if len(r.Groups) != 1 || r.Groups[0].Current.Measured != 1 || r.Groups[0].Current.Busy != 0 ||
			!slices.Contains(r.Current.Reasons, "ambiguous_ap") || !slices.Contains(r.Current.Reasons, "ambiguous_radio") {
			t.Fatalf("paired %v counted an ambiguous radio: %+v", paired, r)
		}
	}
}

func TestPartialTableCannotSupplyHistory(t *testing.T) {
	t.Parallel()
	at := end.Add(-time.Hour)
	a := analyzer(t, trend.BySite)
	add(t, a, sample(at, "ac1", "one", 20, 10))
	partial := sample(at.Add(time.Minute), "ac1", "two", 30, 95)
	partial.Snapshot.Clients.Status = evidence.StatusPartial
	partial.Snapshot.AccessPoints.Status = evidence.StatusPartial
	add(t, a, partial)
	add(t, a, sample(at.Add(2*time.Minute), "ac1", "three", 20, 10))
	r := a.Report(nil)
	if len(r.Groups) != 1 || r.Current.ClientSamples != 2 || r.Current.APSamples != 2 ||
		!slices.Contains(r.Current.Reasons, "incomplete_clients") || !slices.Contains(r.Current.Reasons, "incomplete_aps") {
		t.Fatalf("invalid coverage %+v", r.Current)
	}
	m := r.Groups[0].Current
	if m.Measured != 2 || m.Roams != 0 || m.StationHours != 0 || m.Busy != 0 {
		t.Fatalf("invalid metrics %+v", m)
	}
}

func TestRetainedRadioReadingsExcludedFromTrend(t *testing.T) {
	t.Parallel()
	for _, group := range []trend.GroupBy{trend.BySite, trend.BySSID} {
		for _, state := range []wireless.APState{wireless.APIdle, ""} {
			a := analyzer(t, group)
			s := sample(end.Add(-time.Minute), "ac1", "one", 30, 99)
			s.Snapshot.AccessPoints.Facts[0].State = state
			add(t, a, s)
			r := a.Report(nil)
			if len(r.Groups) != 1 {
				t.Fatalf("%s lost client sample: %+v", group, r)
			}
			m := r.Groups[0].Current
			if m.Measured != 0 || m.BusyPercent != nil || m.Busy != 0 || m.RSSISamples != 1 || m.Scored != 1 {
				t.Errorf("%s state %q: %+v", group, state, m)
			}
		}
	}
}
