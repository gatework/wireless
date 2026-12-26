package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/netops/lease"
	operation "github.com/gatework/netops/operator"
	filelease "github.com/gatework/netops/store/lease"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/store/environment"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"
	"github.com/gatework/netops/term"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

// maxTargets bounds one invocation; a larger list is almost certainly a
// mistake in a file.
const maxTargets = workflow.MaxStations

func (a *app) blockCommand() *cobra.Command {
	block := &cobra.Command{Use: "block", Short: shortBlock}
	block.AddCommand(&cobra.Command{Use: "list", Short: shortBlockList, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return a.listBlacklist(cmd.Context()) }})
	return block
}

var errChangeUndecided = errors.New("执行结果尚待复核")

func (a *app) showStationChange(ctx context.Context, ledger, ref string) error {
	a.offline = true // reviewing stored evidence requires no credentials
	cfg, err := a.config(ctx)
	if err != nil {
		return err
	}
	root := cmp.Or(bootstrap.DataPath(ledger), cfg.JournalDir)
	if evidence.Digest(ref).Valid() {
		review, err := a.loadStationReview(ctx, cfg, root, ref, false)
		if err != nil {
			return err
		}
		if operation.ReviewingChange(ctx) {
			var ds []device.Device
			for _, p := range review.Plans {
				ds = append(ds, p.Target())
			}
			// Discovery can span additional controllers. The approved step
			// envelopes retain every target, baseline and command to be delivered.
			return operation.ReviewChange(ctx, ref, ds, "deploy", struct {
				Environment string                   `json:"environment"`
				Snapshot    string                   `json:"snapshot,omitempty"`
				Save        bool                     `json:"save"`
				Steps       []change.Envelope        `json:"steps"`
				Impact      []workflow.StationImpact `json:"impact,omitempty"`
			}{review.Selection.Environment, review.Selection.Snapshot, review.Save, review.Steps, review.Selection.Impact})
		}
		return a.renderPlans("show", ref, review.Plans, review.Save, review.Selection)
	}
	at, err := journal.OpenAttempt(ctx, root, ref)
	if err != nil {
		return err
	}
	defer at.Close()
	review, err := a.loadStationReview(ctx, cfg, root, at.Plan, false)
	if err != nil {
		return err
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		return err
	}
	rep, err := bootstrap.ReadAttempt(ctx, st, at, review)
	if err != nil {
		return err
	}
	return a.renderAttempt("show", rep)
}

func (a *app) applyStationChange(ctx context.Context, ledger, id string) error {
	cfg, err := a.config(ctx)
	if err != nil {
		return err
	}
	if cfg.Cache.Mode == workflow.ModeOffline {
		return bootstrap.ErrOffline
	}
	root := cmp.Or(bootstrap.DataPath(ledger), cfg.JournalDir)
	review, err := a.loadStationReview(ctx, cfg, root, id, true)
	if err != nil {
		return err
	}

	d, err := cfg.Dialer(ctx)
	if err != nil {
		return err
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		return err
	}
	layout := layoutFor(a.env)
	locks, err := filelease.Open(layout.SharedDir(nboot.LeaseArea))
	if err != nil {
		return err
	}
	at, err := journal.StartAttempt(ctx, root, id)
	if err != nil {
		return err
	}
	defer at.Close()
	index := func(ctx context.Context, status string) error {
		return environment.IndexChange(ctx, layout.DataRoot(), layout.EnvironmentName(cfg.Environment), "wireless", id, at.ID, status)
	}
	if _, err := fmt.Fprintln(a.env.Stderr, "执行 ID", at.ID); err != nil {
		return err
	}
	if err := index(ctx, "started"); err != nil {
		return err
	}
	rep, runErr := bootstrap.ExecuteStations(ctx, st, at, review, cfg.Vendor(), d, a.env.Now, lease.NewManager(locks, nil), operation.ManagedActor(ctx))
	if errors.Is(runErr, bootstrap.ErrStationAuthorization) {
		_ = term.Printf(a.env.Stderr, msgStationNoClaim)
	}
	if rep.Previous != "" {
		msg := msgStationReadOnly
		switch {
		case errors.Is(runErr, bootstrap.ErrStationPending):
			msg = msgStationPending
		case errors.Is(runErr, bootstrap.ErrStationSpent):
			msg = msgStationSpent
		}
		_ = term.Printf(a.env.Stderr, msg, rep.Previous)
	}
	for _, outcome := range rep.Outcomes {
		if outcome.Record.Sent() {
			a.delivery.Sent(at.ID)
		}
	}
	result := a.finishStationChange(ctx, rep, runErr, index)
	return errors.Join(result, a.renderAttempt("apply", rep))
}

func layoutFor(env Env) nboot.Env {
	return nboot.Env{App: "wireless", Home: env.Home, Environ: nboot.Environ(env.Environ)}
}

// Index only a durable conclusion. Indexing errors must not turn a sent
// command into a retryable precheck failure.
func (a *app) finishStationChange(
	ctx context.Context,
	rep bootstrap.AttemptReport,
	runErr error,
	index func(context.Context, string) error,
) error {
	state, result := stationOutcome(rep, runErr)
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	if err := index(persist, state); err != nil {
		_ = term.Printf(a.env.Stderr, msgStationIndexFailure, rep.Execution)
		_, result = stationOutcome(rep, errors.Join(runErr, err))
	}
	return result
}

func stationOutcome(rep bootstrap.AttemptReport, runErr error) (string, error) {
	if errors.Is(runErr, bootstrap.ErrStationPending) {
		return "unconfirmed", errors.Join(errChangeUndecided, runErr)
	}
	if errors.Is(runErr, bootstrap.ErrStationSpent) || errors.Is(runErr, bootstrap.ErrStationAuthorization) {
		return "failed", errors.Join(errIncomplete, runErr)
	}
	incomplete := !rep.Finished || len(rep.Outcomes) == 0
	for _, o := range rep.Outcomes {
		if o.Record.Unconfirmed || o.Record.Sent() && (!rep.Finished || runErr != nil || !o.Succeeded()) {
			return "unconfirmed", errors.Join(errChangeUndecided, runErr)
		}
		incomplete = incomplete || !o.Succeeded()
	}
	if runErr != nil {
		return "failed", runErr
	}
	if incomplete {
		return "failed", errIncomplete
	}
	return "succeeded", nil
}

func (a *app) verifyStationChange(ctx context.Context, ledger, id string) error {
	cfg, err := a.config(ctx)
	if err != nil {
		return err
	}
	if cfg.Cache.Mode == workflow.ModeOffline {
		return bootstrap.ErrOffline
	}
	root := cmp.Or(bootstrap.DataPath(ledger), cfg.JournalDir)
	at, err := journal.OpenAttempt(ctx, root, id)
	if err != nil {
		return err
	}
	defer at.Close()
	review, err := a.loadStationReview(ctx, cfg, root, at.Plan, true)
	if err != nil {
		return err
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		return err
	}
	d, err := cfg.Dialer(ctx)
	if err != nil {
		return err
	}
	proofs, ok, err := bootstrap.VerifyAttempt(ctx, st, at, review, cfg.Vendor(), d)
	if err != nil {
		return err
	}
	if a.json {
		if err := a.writeChangeResult("verify", map[string]any{"execution_id": at.ID, "plan_id": at.Plan, "steps": proofs}); err != nil {
			return err
		}
	} else {
		for _, proof := range proofs {
			a.printf("%s  %s\n", proof.Step, proof.Status)
		}
	}
	if !ok {
		return errChangeUndecided
	}
	return nil
}

func (a *app) planAction(ctx context.Context, root string, kind action.Kind, args []string, all bool, file string, save bool) error {
	inputs, err := a.actionInputs(args, file)
	if err != nil {
		return err
	}
	cfg, err := a.config(ctx)
	if err != nil {
		return err
	}
	scope, err := a.stationScope(ctx, cfg)
	if err != nil {
		return err
	}
	targets, issues, err := scope.Resolve(inputs, all)
	if errors.Is(err, workflow.ErrTooManyStations) {
		return fmt.Errorf("%w: "+msgStationTooMany, ncli.ErrUsage, maxTargets)
	}
	if err != nil {
		return err
	}
	if len(issues) > 0 {
		for _, issue := range issues {
			a.stationIssue(issue)
		}
		return errIncomplete
	}
	if a.partialRead != nil || cfg.Cache.Mode == workflow.ModeLive && len(scope.Incomplete) != 0 {
		a.actionDiagnostic(msgStationLiveIncomplete)
		return errors.Join(errIncomplete, a.partialRead)
	}
	if kind == action.KindKick {
		for _, t := range targets {
			if len(t.Online) == 0 {
				a.actionDiagnostic(msgNotOnline, t.MAC.H3C())
				return errNotFound
			}
		}
	}
	plans, err := scope.StationPlans(kind, targets, cfg.Vendor(), a.env.Now().UTC(), stationAuthor(a.env))
	if err != nil {
		return err
	}
	selection := cfg.StationSelection(scope, inputs, targets)
	selection.Impact = scope.Impacts(plans, targets)
	id, err := bootstrap.SavePlans(ctx, cmp.Or(bootstrap.DataPath(root), cfg.JournalDir), plans, save, selection)
	if err != nil {
		return err
	}
	layout := layoutFor(a.env)
	if err := environment.IndexChange(ctx, layout.DataRoot(), layout.EnvironmentName(cfg.Environment), "wireless", id, "", ""); err != nil {
		return err
	}
	return a.renderPlans("plan."+string(kind), id, plans, save, selection)
}

// stationAuthor names who runs the action, for the audit trail.
func stationAuthor(env Env) string {
	for _, kv := range env.Environ {
		if u, ok := strings.CutPrefix(kv, "USER="); ok {
			return u
		}
	}
	return ""
}

// actionInputs gathers targets from arguments and the --file list.
func (a *app) actionInputs(args []string, file string) ([]string, error) {
	inputs := slices.Clone(args)
	if file != "" {
		lines, err := readTargets(file)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, lines...)
	}
	if len(inputs) == 0 {
		return nil, fmt.Errorf("%w: give a MAC, IP or username, or --file", ncli.ErrUsage)
	}
	if len(inputs) > maxTargets {
		return nil, fmt.Errorf("%w: %d targets exceed the limit of %d", ncli.ErrUsage, len(inputs), maxTargets)
	}
	slices.Sort(inputs)
	return inputs, nil
}

func (a *app) actionDiagnostic(format string, args ...any) {
	w := a.env.Stdout
	if a.json {
		w = a.env.Stderr
	}
	_ = term.Printf(w, format, args...)
}

func (a *app) stationScope(ctx context.Context, cfg *bootstrap.Config) (workflow.StationScope, error) {
	ix, err := a.index(ctx, wireless.DimensionClients, wireless.DimensionDot1X, wireless.DimensionMAC)
	if err != nil && !errors.Is(err, errNotFound) {
		return workflow.StationScope{}, err
	}
	if ix == nil {
		ix = wireless.NewIndex()
	}
	if a.fresh == nil {
		return workflow.StationScope{}, bootstrap.ErrNoTargets
	}
	scope := workflow.SelectStations(a.selected, *a.fresh, ix, cfg.Snapshot != "")
	// Query renderers mark an empty offline response incomplete.
	// A typed MAC can still be blocked in the explicit inventory.
	if cfg.Cache.Mode != workflow.ModeLive && errors.Is(a.partialRead, errIncomplete) && len(ix.Snapshots()) == 0 {
		a.partialRead = nil
	}
	if len(scope.Controllers) == 0 {
		a.actionDiagnostic(msgStationNotSelected)
		return workflow.StationScope{}, bootstrap.ErrNoTargets
	}
	return scope, nil
}

func (a *app) stationIssue(issue workflow.StationIssue) {
	found := issue.Candidates
	candidates := cmp.Or(targetsText(found), msgStationNoCandidate)
	switch {
	case issue.Ambiguous:
		a.actionDiagnostic(msgStationAmbiguous, issue.Input, candidates)
	case len(issue.Missing) != 0:
		a.actionDiagnostic(msgStationMissing, issue.Input, strings.Join(issue.Missing, ", "), candidates)
	case len(wireless.Actionable(found)) == 0:
		a.actionDiagnostic(msgResolveNone, issue.Input, hintsText(found))
	default:
		act := wireless.Actionable(found)
		a.actionDiagnostic(msgResolveMany, issue.Input, len(act), targetsText(act))
	}
}

type planRow struct {
	Step       string   `json:"step"`
	Requires   string   `json:"requires,omitempty"`
	Rollback   []string `json:"rollback,omitempty"`
	Controller string   `json:"controller"`
	MAC        string   `json:"mac"`
	Action     string   `json:"action"`
	Commands   []string `json:"commands"`
	Readback   string   `json:"readback"`
}

// Keep the published per-action schemas when the selected operation shares
// the same Cobra command. Planning also reports the evidence it used.
func (a *app) writeChangeResult(operation string, result any) error {
	var freshness any
	if a.fresh != nil {
		freshness = a.fresh
	}
	return ncli.WriteResult(a.env.Stdout, "wireless.change."+operation+".v1", result, freshness)
}

func (a *app) renderPlans(schemaAction, id string, plans []*change.Plan[action.State], save bool, selection bootstrap.StationSelection) error {
	rows := make([]planRow, 0, len(plans))
	for _, p := range plans {
		c, _ := action.Of(p)
		row := planRow{Step: p.Meta().ID, Requires: c.Requires, Rollback: c.Script.Rollback, Controller: p.Target().Label(), MAC: c.MAC.H3C(), Action: string(c.Action), Readback: c.Script.Readback}
		for _, cmd := range p.Commands() {
			row.Commands = append(row.Commands, cmd.Display())
		}
		rows = append(rows, row)
	}
	if a.json {
		return a.writeChangeResult(schemaAction, stationPlan{ID: id, Steps: rows, Save: save, Selection: selection})
	}
	a.printf("计划 ID %s  保存启动配置 %t\n", id, save)
	if len(selection.UnknownOnline) != 0 {
		a.printf(msgStationUnknown, strings.Join(selection.UnknownOnline, ", "))
	}
	if err := term.Printf(a.env.Stdout, msgPlanTitle, len(plans)); err != nil {
		return err
	}
	impacts := make(map[string]string, len(selection.Impact))
	for _, impact := range selection.Impact {
		impacts[impact.Step] = impactWords[impact.Association] + " · " + impactWords[impact.Expected]
	}
	t := newTable(append(slices.Clone(headPlan), "逆向操作", headImpact)...)
	for _, row := range rows {
		inverse := strings.Join(row.Rollback, " ; ")
		if inverse == "" {
			inverse = "不可逆"
		}
		t.add(row.Controller, row.MAC, row.Action, strings.Join(row.Commands, " ; "), row.Readback, inverse, dash(impacts[row.Step]))
	}
	return t.render(a.env.Stdout)
}

func (a *app) renderAttempt(schemaAction string, rep bootstrap.AttemptReport) error {
	if a.json {
		return a.writeChangeResult(schemaAction, rep)
	}
	a.printf("执行 %s  计划 %s\n", rep.Execution, rep.Plan)
	if rep.Previous != "" {
		a.printf(msgStationOriginal, rep.Previous)
	}
	for _, o := range rep.Outcomes {
		state := statusText(string(o.Record.Status))
		if o.Record.Unconfirmed || o.Record.Sent() && (!rep.Finished || !o.Succeeded()) {
			state = msgStationUnconfirmed
		}
		a.printf("%s  %s  %s  saved=%t  %v\n", o.Device.Label(), o.Plan, state, o.Saved, o.Codes)
	}
	return nil
}

// failureText renders the failure codes of an error in Chinese.
func failureText(err error) string {
	codes := failure.Classify(err)
	out := make([]string, len(codes))
	for i, c := range codes {
		out[i] = term.Chinese().Text(string(c))
	}
	return strings.Join(out, "，")
}

func targetsText(ts []wireless.Target) string {
	parts := make([]string, 0, len(ts))
	for _, t := range ts {
		controllers := t.Online
		if t.Ambiguous {
			controllers = t.Sources
		}
		labels := make([]string, 0, len(controllers))
		for _, controller := range controllers {
			labels = append(labels, controller.Label())
		}
		parts = append(parts, t.MAC.H3C()+"@"+cmp.Or(strings.Join(labels, "/"), "-"))
	}
	return strings.Join(parts, ", ")
}

func hintsText(ts []wireless.Target) string {
	if len(ts) == 0 {
		return ""
	}
	if slices.ContainsFunc(ts, func(t wireless.Target) bool { return slices.Contains(t.Evidence, wireless.EvidenceBlocked) }) {
		return fmt.Sprintf(msgStationHints, targetsText(ts))
	}
	return fmt.Sprintf(msgConflictHint, targetsText(ts))
}

func statusText(s string) string {
	if w, ok := outcomeWords[s]; ok {
		return w
	}
	return dash(s)
}
