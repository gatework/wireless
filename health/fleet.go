package health

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

// DimensionFleetClients is complete only when the selected client tables
// can be compared. It gates the cross-AC rule independently of local rules.
const DimensionFleetClients evidence.Dimension = "fleet_clients"

// ClientWitness identifies the independently collected client table of one AC.
type ClientWitness struct {
	DeviceKey     string
	ObservationID string
	ObservedAt    time.Time
	// AP evidence is optional. A reused table cannot suppress a duplicate.
	APObservationID string
	APObservedAt    time.Time
}

// An immutable assessment has one collection. A missing or reused AP
// receipt prevents only that member from establishing a pair.
func witnessedTunnels(snapshots []*wireless.Snapshot, witnesses map[string]ClientWitness) map[string]wireless.TunnelSource {
	if witnesses == nil {
		return nil
	}
	count := make(map[string]int)
	for _, w := range witnesses {
		count[strings.TrimSpace(w.APObservationID)]++
		count[strings.TrimSpace(w.ObservationID)]++
	}
	sources := make(map[string]wireless.TunnelSource, len(witnesses))
	for _, s := range snapshots {
		w := witnesses[s.Controller.Host]
		id := strings.TrimSpace(w.APObservationID)
		if id != "" && count[id] == 1 && w.APObservedAt.Equal(s.AccessPoints.ObservedAt) {
			sources[s.Controller.Host] = wireless.TunnelSource{APs: "sweep", Clients: "sweep"}
		}
	}
	return sources
}

// WitnessedView uses the same fresh receipts as an immutable assessment.
// An incomplete fleet cannot corroborate replicated clients.
func WitnessedView(ix *wireless.Index, witnesses map[string]ClientWitness) *wireless.Index {
	if witnesses == nil {
		return ix.Physical()
	}
	snapshots := ix.Snapshots()
	sources := witnessedTunnels(snapshots, witnesses)
	if _, status := fleetClients(snapshots, witnesses); !status.Complete() {
		for host, source := range sources {
			source.Clients = ""
			sources[host] = source
		}
	}
	return ix.ServiceView(sources)
}

// RunWitnessed evaluates an immutable collection. Witnesses are keyed by
// controller host. A missing or reused client receipt cannot corroborate a
// duplicate or establish that the selected fleet had no duplicates.
func (in *Inspector) RunWitnessed(ctx context.Context, ix *wireless.Index, witnesses map[string]ClientWitness) (Report, error) {
	if witnesses == nil {
		witnesses = map[string]ClientWitness{}
	}
	return in.run(ctx, ix, nil, true, witnesses)
}

type participant struct {
	ClientWitness
	snapshot *wireless.Snapshot
}

func fleetClients(snapshots []*wireless.Snapshot, witnesses map[string]ClientWitness) (map[string]participant, evidence.Status) {
	if witnesses != nil && len(witnesses) != len(snapshots) {
		return nil, evidence.StatusPartial
	}
	var window observationWindow
	seen := map[string]bool{}
	fleet := make(map[string]participant, len(snapshots))
	keys := make(map[string]bool, len(snapshots))
	for _, s := range snapshots {
		host := s.Controller.Host
		w := ClientWitness{DeviceKey: host, ObservedAt: s.ClientTime()}
		if witnesses != nil {
			w = witnesses[host]
			w.ObservationID = strings.TrimSpace(w.ObservationID)
			w.DeviceKey = strings.TrimSpace(w.DeviceKey)
			if w.ObservationID == "" || seen[w.ObservationID] || w.ObservedAt.IsZero() || !w.ObservedAt.Equal(s.Clients.ObservedAt) {
				return nil, evidence.StatusPartial
			}
			seen[w.ObservationID] = true
		}
		if len(snapshots) > 1 && !window.include(w.ObservedAt) {
			return nil, evidence.StatusPartial
		}
		if host == "" || fleet[host].snapshot != nil || w.DeviceKey == "" || keys[w.DeviceKey] ||
			!s.HasFullClientTable() || s.AmbiguousIdentity(wireless.DimensionClients) {
			return nil, evidence.StatusPartial
		}
		keys[w.DeviceKey] = true
		fleet[host] = participant{w, s}
	}
	return fleet, evidence.StatusComplete
}

func duplicateMAC(in assess.Input[Controller]) []assess.Finding {
	model := in.Model
	var out []assess.Finding
	for _, c := range model.Snapshot.Clients.Facts {
		claims := model.Index.Controllers(c.MAC)
		if len(claims) < 2 {
			continue
		}
		slices.SortFunc(claims, func(a, b wireless.Controller) int {
			return cmp.Compare(model.fleet[a.Host].DeviceKey, model.fleet[b.Host].DeviceKey)
		})
		// Save a private object on each contributing AC with its own receipt.
		// Only the stable first device emits the combined, user-facing finding.
		if o := model.observed[RuleDuplicateMAC]; o != nil && o.subjects != nil {
			model.observed[RuleDuplicateMAC].subjects[model.object(model.client(c.MAC))] = "fail"
		}
		if claims[0].Host != model.Snapshot.Controller.Host {
			continue
		}
		f := assess.Finding{Subject: model.client(c.MAC)}
		labels := make([]string, 0, len(claims))
		for _, claim := range claims {
			p := model.fleet[claim.Host]
			labels = append(labels, claim.Label())
			for _, source := range p.snapshot.Clients.Sources {
				source.Device = p.DeviceKey
				f.Evidence = append(f.Evidence, source)
			}
			if p.ObservationID != "" {
				f.Fields = append(f.Fields, evidence.Field{Key: "observation_id", Value: p.ObservationID})
			}
		}
		f.Actual = strings.Join(labels, ", ")
		out = append(out, f)
	}
	return out
}
