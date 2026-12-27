package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os/user"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/apply"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/change"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/lease"
	operation "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/journal"
	filelease "github.com/gatework/netops/v2/store/lease"
	"github.com/gatework/netops/v2/term"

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
				Environment    string                     `json:"environment"`
				Snapshot       string                     `json:"snapshot,omitempty"`
				Save           bool                       `json:"save"`
				SavePolicy     int                        `json:"save_policy,omitempty"`
				SaveProcedures map[string]evidence.Digest `json:"save_procedures,omitempty"`
				Steps          []change.Envelope          `json:"steps"`
				Impact         []workflow.StationImpact   `json:"impact,omitempty"`
			}{review.Selection.Environment, review.Selection.Snapshot, review.Save, review.SavePolicy, review.SaveProcedures, review.Steps, review.Selection.Impact})
		}
		return a.renderPlans("show", ref, review)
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
	err = a.renderAttempt("show", rep)
	for _, f := range rep.Facts {
		if f.SaveAcknowledged && !f.StartupVerified {
			return term.WithIssue(errors.Join(errChangeUndecided, err), term.Issue{Code: "startup_unverified"})
		}
	}
	return err
}

func (a *app) applyStationChange(ctx context.Context, ledger, id string) error {
	actor := stationAuthor()
	if actor == "" || a.env.linked || a.env.OperatorEnvironment != "" || operation.ManagedActor(ctx) != "" {
		return ops.ErrUnauthorized
	}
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
	ctx = stationGrant(ctx, func(ctx context.Context, target device.Device) bool {
		return stationAuthor() == actor && cfg.StationAllowed(ctx, review, target)
	})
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
		return environment.IndexChange(ctx, layout.DatabaseTarget(layout.EnvironmentName(cfg.Environment)), layout.EnvironmentName(cfg.Environment), "wireless", id, at.ID, status)
	}
	failPreflight := func(stage string, cause error) error {
		rep, reportErr := bootstrap.FailStationPreflight(ctx, st, at, review, actor, stage)
		result := a.finishStationChange(ctx, rep, errors.Join(cause, reportErr), index)
		return term.WithIssue(errors.Join(result, a.renderAttempt("apply", rep)), term.Issue{Code: "preflight_failed", Reason: stage})
	}
	if err := term.Printf(a.env.Stderr, "执行 ID %s\n", at.ID); err != nil {
		return failPreflight("output", err)
	}
	if err := index(ctx, "started"); err != nil {
		return failPreflight("index", err)
	}
	rep, runErr := bootstrap.ExecuteStations(ctx, st, at, review, cfg.Vendor(), d, a.env.Now, lease.NewManager(locks, nil), actor, cfg.StationPolicy)
	a.reportStationClaim(rep.Previous, runErr)
	for _, outcome := range rep.Outcomes {
		if outcome.Record.Sent() {
			a.delivery.Sent(at.ID)
		}
	}
	result := a.finishStationChange(ctx, rep, runErr, index)
	return errors.Join(result, a.renderAttempt("apply", rep))
}

func (a *app) reportStationClaim(previous string, runErr error) {
	if errors.Is(runErr, bootstrap.ErrStationAuthorization) {
		_ = term.Printf(a.env.Stderr, msgStationNoClaim)
	}
	if previous != "" {
		msg := msgStationReadOnly
		switch {
		case errors.Is(runErr, bootstrap.ErrStationPending):
			msg = msgStationPending
		case errors.Is(runErr, bootstrap.ErrStationSpent):
			msg = msgStationSpent
		}
		_ = term.Printf(a.env.Stderr, msg, previous)
	}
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
		state, result = stationOutcome(rep, errors.Join(runErr, err))
	}
	ncli.OperationLogger(ctx).InfoContext(ctx, "change", "module", "wireless", "operation", "wireless.change.apply",
		"stage", "execution", "execution_id", rep.Execution, "status", state)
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
			f := rep.Facts[o.Plan]
			if f.SaveAcknowledged && !f.StartupVerified {
				return "unconfirmed", term.WithIssue(errors.Join(errChangeUndecided, runErr), term.Issue{Code: "startup_unverified"})
			}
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
	ctx = stationGrant(ctx, func(ctx context.Context, target device.Device) bool {
		return cfg.StationReadAllowed(ctx, review, target)
	})
	proofs, ok, err := bootstrap.VerifyAttempt(ctx, st, at, review, cfg.Vendor(), d)
	return a.renderVerification(stationVerification{
		Execution: at.ID, Plan: at.Plan, Steps: proofs, SavePolicy: review.SavePolicy,
		StationEvidence: review.Selection.StationEvidence,
		NotChecked:      len(review.Plans) - len(proofs),
	}, ok, err)
}

func (a *app) planAction(ctx context.Context, root string, kind action.Kind, args []string, all bool, file string, save bool, ticket string) error {
	inputs, err := a.actionInputs(args, file)
	if err != nil {
		return err
	}
	cfg, err := a.config(ctx)
	if err != nil {
		return err
	}
	scope, err := a.stationScope(ctx, cfg)
	if errors.Is(err, bootstrap.ErrNoTargets) && a.json {
		return a.rejectPlan([]stationPlanIssue{{Code: "no_controllers", Next: "review_controller_scope"}}, 0)
	}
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
		return a.rejectStationInputs(issues)
	}
	if a.partialRead != nil || cfg.Cache.Mode == workflow.ModeLive && len(scope.Incomplete) != 0 {
		if a.json {
			detail := planIssue(workflow.StationIssue{Missing: scope.Incomplete})
			detail.Code, detail.Next = "incomplete_collection", "review_collection"
			return a.rejectPlan([]stationPlanIssue{detail}, 0)
		}
		a.actionDiagnostic(msgStationLiveIncomplete)
		return errors.Join(errIncomplete, a.partialRead)
	}
	if kind == action.KindKick {
		for _, t := range targets {
			if len(t.Online) == 0 {
				if a.json {
					detail := planIssue(workflow.StationIssue{Missing: scope.UnknownOnline})
					detail.Code, detail.Next = "no_online_association", "review_association"
					return a.rejectPlan([]stationPlanIssue{detail}, 0)
				}
				a.actionDiagnostic(msgNotOnline, t.MAC.H3C())
				return errNotFound
			}
		}
	}
	plans, err := scope.StationPlans(kind, targets, cfg.Vendor(), a.env.Now().UTC(), stationAuthor(), ticket)
	if err != nil {
		return err
	}
	selection := cfg.StationSelection(scope, inputs, targets)
	selection.Impact = scope.Impacts(plans, targets)
	selection.StationEvidence = stationEvidence(a.fresh, kind)
	id, review, err := bootstrap.IssueProtectedReview(ctx, cmp.Or(bootstrap.DataPath(root), cfg.JournalDir), plans, save, selection, a.protectStationEvidence(cfg))
	if err != nil {
		return err
	}
	layout := layoutFor(a.env)
	if err := environment.IndexChange(ctx, layout.DatabaseTarget(layout.EnvironmentName(cfg.Environment)), layout.EnvironmentName(cfg.Environment), "wireless", id, "", ""); err != nil {
		return err
	}
	return a.renderPlans("plan", id, review)
}

func stationEvidence(fresh *workflow.Freshness, kind action.Kind) bootstrap.StationEvidence {
	refs := map[string]bool{}
	if fresh != nil {
		for _, row := range fresh.Controllers {
			for _, e := range row.Evidence {
				if e.AttemptID != "" {
					refs[e.AttemptID] = true
				}
				if !e.Fallback && e.CollectionID != "" {
					refs[e.CollectionID] = true
				}
			}
		}
	}
	dims := []evidence.Dimension{wireless.DimensionClients}
	if kind != action.KindKick {
		dims = append(dims, wireless.DimensionConfiguration)
	}
	return bootstrap.StationEvidence{Collections: slices.Sorted(maps.Keys(refs)), RefreshDimensions: dims}
}

func (a *app) protectStationEvidence(cfg *bootstrap.Config) func(context.Context, string, []string) error {
	return func(ctx context.Context, id string, collections []string) (err error) {
		path, err := a.historyPath(cfg)
		if err != nil {
			return err
		}
		db, err := environment.OpenWriter(ctx, path, layoutFor(a.env).EnvironmentName(cfg.Environment))
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, db.Close()) }()
		holds := make([]environment.Hold, 0, len(collections))
		for _, ref := range collections {
			holds = append(holds, environment.Hold{CollectionID: ref, Kind: "wireless_plan", Owner: id})
		}
		return db.SetHolds(ctx, holds, true)
	}
}

// stationAuthor names who runs the action, for the audit trail.
func stationAuthor() string {
	current, err := user.Current()
	if err != nil {
		return ""
	}
	return current.Username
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
	ix, err := a.stationPlanIndex(ctx, cfg)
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
	case issue.IdentityMismatch:
		a.actionDiagnostic(msgStationIdentityMismatch, strings.Join(issue.Missing, ", "))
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
	Ticket     string   `json:"ticket,omitempty"`
	Step       string   `json:"step"`
	Requires   string   `json:"requires,omitempty"`
	Rollback   []string `json:"rollback,omitempty"`
	Controller string   `json:"controller"`
	MAC        string   `json:"mac"`
	Action     string   `json:"action"`
	Commands   []string `json:"commands"`
	Readback   string   `json:"readback"`
}

// All plan kinds share the same operation schema and resolution evidence.
func (a *app) writeChangeResult(operation string, result any) error {
	var freshness any
	if a.fresh != nil {
		freshness = a.fresh
	}
	return ncli.WriteResult(a.env.Stdout, resultSchema("change."+operation), result, freshness)
}

func (a *app) renderPlans(schemaAction, id string, review *bootstrap.StationReview) error {
	plans, save, selection := review.Plans, review.Save, review.Selection
	rows := make([]planRow, 0, len(plans))
	for _, p := range plans {
		c, _ := action.Of(p)
		row := planRow{Ticket: p.Meta().Ticket, Step: p.Meta().ID, Requires: c.Requires, Rollback: c.Script.Rollback, Controller: p.Target().Label(), MAC: c.MAC.H3C(), Action: string(c.Action), Readback: c.Script.Readback}
		for _, cmd := range p.Commands() {
			row.Commands = append(row.Commands, cmd.Display())
		}
		rows = append(rows, row)
	}
	if a.json {
		return a.writeChangeResult(schemaAction, stationPlan{ID: id, Steps: rows, Save: save, Selection: selection, SavePolicy: review.SavePolicy, SaveProcedures: review.SaveProcedures})
	}
	a.printf("计划 ID %s  保存启动配置 %t\n", id, save)
	a.renderSaveProcedures(review.SavePolicy, review.SaveProcedures)
	if len(rows) > 0 && rows[0].Ticket != "" {
		a.printf("工单 %s\n", term.SingleLine(rows[0].Ticket))
	}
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
	if rep.Preflight != nil {
		a.printf("预检失败 %s  未发送设备命令\n", rep.Preflight.Stage)
		return nil
	}
	a.renderSaveProcedures(rep.SavePolicy, rep.SaveProcedures)
	if rep.Previous != "" {
		a.printf(msgStationOriginal, rep.Previous)
	}
	for _, o := range rep.Outcomes {
		state := statusText(string(o.Record.Status))
		if o.Record.Unconfirmed || o.Record.Sent() && (!rep.Finished || !o.Succeeded()) {
			state = msgStationUnconfirmed
		}
		a.printf("%s  %s  %s  %v\n", o.Device.Label(), o.Plan, state, o.Codes)
		if f, ok := rep.Facts[o.Plan]; ok {
			a.renderStationFacts(f)
		}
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

// Caller restrictions are additional to the current local inventory on
// every session, including read-only verification after a partial change.
func stationGrant(ctx context.Context, current func(context.Context, device.Device) bool) context.Context {
	allow := operation.DeviceAuthorization(ctx)
	return (operation.Operation{}).WithDeviceAuthorization(ctx, func(module string, target device.Device) bool {
		return module == "wireless" && (allow == nil || allow(module, target)) && current(ctx, target)
	})
}
