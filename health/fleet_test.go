package health_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

func TestDuplicateMACRequiresComparableFleet(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                                   string
		partial, missing, reused, extra, point bool
		lag                                    time.Duration
	}{
		{name: "complete"}, {name: "one station", point: true}, {name: "partial", partial: true}, {name: "missing witness", missing: true},
		{name: "reused observation", reused: true}, {name: "extra witness", extra: true},
		{name: "within same sweep", lag: 30 * time.Minute}, {name: "unrelated sweeps", lag: 30*time.Minute + time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b := snapshot(), snapshot()
			b.Controller.Host = "198.51.100.2"
			b.CollectedAt = b.CollectedAt.Add(tc.lag)
			witnesses := map[string]health.ClientWitness{}
			for i, s := range []*wireless.Snapshot{a, b} {
				s.Clients.ObservedAt = s.CollectedAt
				s.Clients.Sources = []evidence.SourceRef{{Command: "clients", Digest: evidence.DigestString(s.Controller.Host)}}
				key := []string{"key-b", "key-a"}[i]
				witnesses[s.Controller.Host] = health.ClientWitness{DeviceKey: key, ObservationID: "id-" + key, ObservedAt: s.Clients.ObservedAt}
			}
			if tc.point {
				b.Station = &wireless.StationCoverage{MAC: b.Clients.Facts[0].MAC, Association: evidence.StatusComplete, ObservedAt: b.Clients.ObservedAt}
			}
			if tc.partial {
				b.Clients.Status = evidence.StatusPartial
			}
			if tc.reused {
				w := witnesses[b.Controller.Host]
				w.ObservationID = witnesses[a.Controller.Host].ObservationID
				witnesses[b.Controller.Host] = w
			}
			if tc.extra {
				witnesses["198.51.100.3"] = health.ClientWitness{DeviceKey: "key-c", ObservationID: "id-key-c", ObservedAt: a.CollectedAt}
			}
			if tc.missing {
				delete(witnesses, b.Controller.Host)
			}
			in, err := health.New(assess.Policy{}, nil, options())
			if err != nil {
				t.Fatal(err)
			}
			for _, ix := range []*wireless.Index{wireless.NewIndex(a, b), wireless.NewIndex(b, a)} {
				rep, err := in.RunWitnessed(t.Context(), ix, witnesses)
				if err != nil {
					t.Fatal(err)
				}
				var got []assess.Finding
				for _, f := range rep.Findings() {
					if f.Rule == health.RuleDuplicateMAC {
						got = append(got, f)
					}
				}
				if tc.point || tc.partial || tc.reused || tc.missing || tc.extra || tc.lag > 30*time.Minute {
					if len(got) != 0 {
						t.Fatal("unsupported confirmation", got)
					}
					for _, c := range rep.Controllers {
						if !slices.ContainsFunc(c.Assessment.Rules, func(r assess.RuleOutcome) bool {
							return r.Rule == health.RuleDuplicateMAC && r.State == assess.RuleSkipped
						}) {
							t.Fatalf("incomplete evidence returned pass: %+v", c)
						}
					}
					continue
				}
				if len(got) != 1 || got[0].Actual != b.Controller.Label()+", "+a.Controller.Label() || len(got[0].Evidence) != 2 || got[0].Evidence[0].Device != "key-a" || got[0].Evidence[1].Device != "key-b" || len(got[0].Fields) != 2 || got[0].Fields[0].Value != "id-key-a" || got[0].Fields[1].Value != "id-key-b" {
					t.Fatalf("inconsistent evidence: %+v", got)
				}
				for _, c := range rep.Controllers {
					w := witnesses[c.Controller.Host]
					rows := in.Outcomes(c, assess.Observation{DeviceKey: w.DeviceKey, ObservationID: w.ObservationID, Rule: string(health.RuleDuplicateMAC), Status: "pass"})
					if len(rows) != 1 || rows[0].Status != "fail" || rows[0].ObservationID != w.ObservationID {
						t.Fatalf("missing local witness: %+v", rows)
					}
				}
			}
		})
	}
}

func TestUncertainFactsCannotResolveFindings(t *testing.T) {
	t.Parallel()
	s := rfSnapshot()
	s.Dot1X = complete[wireless.AuthSession](wireless.DimensionDot1X)
	for i := range s.Clients.Facts {
		c := &s.Clients.Facts[i]
		c.IPv4State = wireless.AddressInvalid
		c.APID = 41
		c.AKM, c.Username = "802.1x", "alice"
		s.Dot1X.Facts = append(s.Dot1X.Facts, wireless.AuthSession{Kind: wireless.AuthDot1X, MAC: c.MAC, Username: "bob"})
	}
	s.AccessPoints.Facts[0].ID = 42
	s.MAC = complete[wireless.AuthSession](wireless.DimensionMAC)
	in, err := health.New(assess.Policy{}, nil, options())
	if err != nil {
		t.Fatal(err)
	}
	rep, err := in.RunCollected(t.Context(), wireless.NewIndex(s))
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []assess.RuleID{health.RuleClientNoIPv4, health.RuleClientNoSession, health.RulePoorQualityShare} {
		rows := in.Outcomes(rep.Controllers[0], assess.Observation{Rule: string(rule), Status: "pass"})
		if len(rows) != 1 || rows[0].Status != "unobserved" {
			t.Fatalf("%s unsupported conclusion: %+v", rule, rows)
		}
	}
}
