package cli

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gatework/netops/v2/assess"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/bootstrap"
)

type inspectedCollection struct {
	id, root, name string
	members        map[string]inspectedMember
	partial        bool
}

func (a *app) healthIndex(ctx context.Context, collect bool, maxAge time.Duration) (*wireless.Index, *inspectedCollection, error) {
	if !collect {
		ix, err := a.index(ctx)
		if err != nil {
			return nil, nil, err
		}
		return a.fresh.IncludeMissing(ix), nil, nil
	}
	if a.snapshot != "" || a.offline {
		return nil, nil, errors.New("--collect 不能与 --snapshot 或 --offline 同用")
	}
	cfg, err := a.loadConfig(ctx, bootstrap.Options{Reuse: maxAge > 0})
	if err != nil {
		return nil, nil, err
	}
	if cfg.Snapshot != "" {
		return nil, nil, errors.New("--collect 与固定快照冲突")
	}
	result, collectErr := a.collect(ctx, nil, 0, a.json, maxAge, ops.Notify{}, "")
	if result.CollectionID == "" {
		return nil, nil, errors.Join(collectErr, errors.New("缺少本次采集记录"))
	}
	layout := nboot.Env{App: "wireless", Home: a.env.Home, Environ: nboot.Environ(a.env.Environ)}
	c := &inspectedCollection{id: result.CollectionID, root: layout.DatabaseTarget(layout.EnvironmentName(cfg.Environment)), name: layout.EnvironmentName(cfg.Environment), members: map[string]inspectedMember{}, partial: collectErr != nil}
	path, err := environment.Path(c.root, c.name)
	if err != nil {
		return nil, nil, err
	}
	var snapshots []*wireless.Snapshot
	vendor := cfg.Vendor()
	a.checkReceipts(result.Receipts)
	for _, r := range result.Receipts {
		key := r.DeviceKey()
		m, err := environment.LoadMember(ctx, path, c.id, key)
		if err != nil {
			return nil, nil, err
		}
		host := r.Device.Mgmt.String()
		if _, exists := c.members[host]; exists {
			return nil, nil, errors.New("wireless: ambiguous assessment controller")
		}
		member := inspectedMember{key: key, dimensions: map[evidence.Dimension]witness{}}
		for _, dim := range m.Receipt.Dimensions {
			if id := observations.Source(&m, c.id, dim.Dimension); id != "" {
				member.dimensions[dim.Dimension] = witness{id, dim.ObservedAt}
			}
		}
		c.members[host] = member
		capture := m.Capture
		capture.Host = r.Device.Mgmt
		c.partial = c.partial || r.Failure != ""
		snapshot, err := vendor.DecodeContext(ctx, capture)
		if err != nil {
			return nil, nil, err
		}
		snapshots = append(snapshots, snapshot)
	}
	return wireless.NewIndex(snapshots...), c, nil
}

type witness struct {
	id string
	at time.Time
}
type inspectedMember struct {
	key        string
	dimensions map[evidence.Dimension]witness
}

func (c *inspectedCollection) clientWitnesses() map[string]health.ClientWitness {
	out := make(map[string]health.ClientWitness, len(c.members))
	for host, m := range c.members {
		w := m.dimensions[wireless.DimensionClients]
		out[host] = health.ClientWitness{DeviceKey: m.key, ObservationID: w.id, ObservedAt: w.at}
	}
	return out
}

// A multi-command rule is only as fresh as its oldest necessary witness.
func (m inspectedMember) source(required []evidence.Dimension) witness {
	var oldest witness
	for _, dim := range required {
		if dim == health.DimensionFleetClients {
			continue
		}
		w, ok := m.dimensions[dim]
		if !ok {
			return witness{}
		}
		if oldest.id == "" || w.at.Before(oldest.at) {
			oldest = w
		}
	}
	return oldest
}

func (c *inspectedCollection) record(ctx context.Context, report health.Report, in *health.Inspector) error {
	catalog, err := health.Catalog()
	if err != nil {
		return err
	}
	metas := map[assess.RuleID]assess.Meta{}
	for _, rule := range catalog.Metas() {
		metas[rule.ID] = rule
	}
	var findings []environment.Finding
	var objects []assess.Observation
	for _, r := range report.Controllers {
		m := c.members[r.Controller.Host]
		key := m.key
		if key == "" {
			return errors.New("wireless: missing assessment member")
		}
		observed := map[assess.RuleID]assess.Severity{}
		for _, finding := range r.Assessment.Findings {
			observed[finding.Rule] = max(observed[finding.Rule], finding.Severity)
		}
		for _, outcome := range r.Assessment.Rules {
			status := string(outcome.State)
			if outcome.State == assess.RuleRan {
				status = "pass"
				if outcome.Findings > 0 {
					status = "fail"
				}
			}
			severity := observed[outcome.Rule]
			if severity == assess.SeverityUnset {
				severity = metas[outcome.Rule].Severity
			}
			src := m.source(metas[outcome.Rule].Requires)
			base := assess.Observation{DeviceKey: key, Rule: string(outcome.Rule), Status: status, Severity: severity.String(), ObservationID: src.id, ObservedAt: src.at}
			if outcome.State == assess.RuleRan && src.id == "" {
				base.Status = "incomplete"
			}
			rows := in.Outcomes(r, base)
			objects = append(objects, rows...)
			// A combined fleet finding is displayed only once, but its
			// contributing ACs each have an independently witnessed failure.
			if slices.ContainsFunc(rows, func(row assess.Observation) bool { return row.Status == "fail" }) {
				status = "fail"
			}
			findings = append(findings, environment.Finding{DeviceKey: key, Rule: string(outcome.Rule), Severity: severity.String(), Status: status})
		}
	}
	return environment.PublishEvaluation(ctx, c.root, c.name, c.id, findings, objects)
}
