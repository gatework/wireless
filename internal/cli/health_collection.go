package cli

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/netops/assess"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

type inspectedCollection struct {
	id, root, name string
	keys           map[string]string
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
	cfg, err := a.config(ctx)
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
	c := &inspectedCollection{id: result.CollectionID, root: layout.DataRoot(), name: layout.EnvironmentName(cfg.Environment), keys: map[string]string{}, partial: collectErr != nil}
	path, err := environment.Path(c.root, c.name)
	if err != nil {
		return nil, nil, err
	}
	var snapshots []*wireless.Snapshot
	vendor := cfg.Vendor()
	for _, r := range result.Receipts {
		key := r.DeviceKey()
		m, err := environment.LoadMember(ctx, path, c.id, key)
		if err != nil {
			return nil, nil, err
		}
		c.keys[r.Device.Mgmt.String()] = key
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

func (c *inspectedCollection) record(ctx context.Context, report health.Report) error {
	catalog, err := health.Catalog()
	if err != nil {
		return err
	}
	severities := map[assess.RuleID]assess.Severity{}
	for _, rule := range catalog.Metas() {
		severities[rule.ID] = rule.Severity
	}
	var findings []environment.Finding
	for _, r := range report.Controllers {
		key := c.keys[r.Controller.Host]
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
				severity = severities[outcome.Rule]
			}
			findings = append(findings, environment.Finding{DeviceKey: key, Rule: string(outcome.Rule), Severity: severity.String(), Status: status})
		}
	}
	return environment.PublishAssessment(ctx, c.root, c.name, c.id, findings)
}
