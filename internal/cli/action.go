package cli

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/gatework/netops/lease"
	operation "github.com/gatework/netops/operator"
	filelease "github.com/gatework/netops/store/lease"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/store/environment"

	"github.com/spf13/cobra"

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
	"github.com/gatework/wireless/vendors/h3c"
)

// maxTargets bounds one invocation; a larger list is almost certainly a
// mistake in a file.
const maxTargets = 500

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
	root := cmp.Or(ledger, cfg.JournalDir)
	if evidence.Digest(ref).Valid() {
		review, err := a.loadStationReview(ctx, cfg, root, ref)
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
				Environment string            `json:"environment"`
				Snapshot    string            `json:"snapshot,omitempty"`
				Save        bool              `json:"save"`
				Steps       []change.Envelope `json:"steps"`
			}{review.Selection.Environment, review.Selection.Snapshot, review.Save, review.Steps})
		}
		return a.renderPlans("show", ref, review.Plans, review.Save, review.Selection)
	}
	at, err := journal.OpenAttempt(ctx, root, ref)
	if err != nil {
		return err
	}
	review, err := a.loadStationReview(ctx, cfg, root, at.Plan)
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
	root := cmp.Or(ledger, cfg.JournalDir)
	review, err := bootstrap.LoadPlans(ctx, root, id, cfg.Vendor())
	if err != nil {
		return err
	}

	if err := cfg.CheckStationScope(review); err != nil {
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
	at, err := journal.StartAttempt(ctx, root, id)
	if err != nil {
		return err
	}
	layout := nboot.Env{App: "wireless", Home: a.env.Home, Environ: nboot.Environ(a.env.Environ)}
	if err := environment.IndexChange(ctx, layout.DataRoot(), layout.EnvironmentName(cfg.Environment), "wireless", id, at.ID, "started"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(a.env.Stderr, "执行 ID", at.ID); err != nil {
		return err
	}
	locks, err := filelease.Open(layout.SharedDir(nboot.LeaseArea))
	if err != nil {
		return err
	}
	rep, runErr := bootstrap.ExecuteStations(ctx, st, at, review, cfg.Vendor(), d, a.env.Now, lease.NewManager(locks, nil), operation.ManagedActor(ctx))
	if err := a.renderAttempt("apply", rep); err != nil {
		return err
	}
	return stationOutcome(rep, runErr)
}

func stationOutcome(rep bootstrap.AttemptReport, runErr error) error {
	var incomplete bool
	for _, o := range rep.Outcomes {
		if o.Record.Unconfirmed || o.Record.Sent() && (runErr != nil || !o.Succeeded()) {
			return errors.Join(errChangeUndecided, runErr)
		}
		incomplete = incomplete || !o.Succeeded()
	}
	if runErr != nil {
		return runErr
	}
	if incomplete || !rep.Finished {
		return errIncomplete
	}
	return nil
}

func (a *app) verifyStationChange(ctx context.Context, ledger, id string) error {
	cfg, err := a.config(ctx)
	if err != nil {
		return err
	}
	if cfg.Cache.Mode == workflow.ModeOffline {
		return bootstrap.ErrOffline
	}
	root := cmp.Or(ledger, cfg.JournalDir)
	at, err := journal.OpenAttempt(ctx, root, id)
	if err != nil {
		return err
	}
	review, err := bootstrap.LoadPlans(ctx, root, at.Plan, cfg.Vendor())
	if err != nil {
		return err
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		return err
	}
	if err := cfg.CheckStationScope(review); err != nil {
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
	ix, err := a.index(ctx, wireless.DimensionClients, wireless.DimensionDot1X, wireless.DimensionMAC)
	if err != nil && !errors.Is(err, errNotFound) {
		return err
	}
	if cfg.Cache.Mode == workflow.ModeLive && ix != nil {
		for _, snap := range ix.Snapshots() {
			if !snap.Coverage().Complete(wireless.DimensionClients, wireless.DimensionDot1X, wireless.DimensionMAC) {
				return fmt.Errorf("%w: 控制器 %s 的终端或认证证据不完整", errIncomplete, snap.Controller.Label())
			}
		}
	}
	if a.partialRead != nil {
		return errors.Join(errIncomplete, a.partialRead)
	}
	targets, err := a.resolveTargets(ix, inputs, all)
	if err != nil {
		return err
	}
	plans, err := a.planTargets(ctx, kind, targets, ix)
	if err != nil {
		return err
	}
	selection := bootstrap.StationSelection{Inputs: inputs, Targets: targets}
	if cfg.Environment != nil {
		selection.Environment = cfg.Environment.Name
	}
	if cfg.Snapshot != "" {
		selection.Snapshot = cfg.SnapshotSet.ID
	}
	if ix != nil {
		for _, snap := range ix.Snapshots() {
			for _, sources := range [][]evidence.SourceRef{snap.Clients.Sources, snap.Dot1X.Sources, snap.MAC.Sources} {
				for _, src := range sources {
					src.Device = snap.Controller.Host
					selection.Sources = append(selection.Sources, src)
				}
			}
		}
	}
	id, err := bootstrap.SavePlans(ctx, cmp.Or(root, cfg.JournalDir), plans, save, selection)
	if err != nil {
		return err
	}
	layout := nboot.Env{App: "wireless", Home: a.env.Home, Environ: nboot.Environ(a.env.Environ)}
	if err := environment.IndexChange(ctx, layout.DataRoot(), layout.EnvironmentName(cfg.Environment), "wireless", id, "", ""); err != nil {
		return err
	}
	return a.renderPlans("plan."+string(kind), id, plans, save, selection)
}

// operator names who runs the action, for the audit trail.
func operator(env Env) string {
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
	return inputs, nil
}

func (a *app) actionDiagnostic(format string, args ...any) {
	w := a.env.Stdout
	if a.json {
		w = a.env.Stderr
	}
	_ = term.Printf(w, format, args...)
}

// resolveTargets turns each input into exactly one station, or into
// several only with --all; anything ambiguous or unknown stops the run
// before a command is planned.
func (a *app) resolveTargets(ix *wireless.Index, inputs []string, all bool) ([]wireless.Target, error) {
	if ix == nil {
		ix = wireless.NewIndex()
	}
	var out []wireless.Target
	failed := false
	for _, in := range inputs {
		q, err := wireless.ParseQuery(in)
		if err != nil {
			return nil, err
		}
		found := ix.Resolve(q)
		act := wireless.Actionable(found)
		switch {
		case len(act) == 0:
			a.actionDiagnostic(msgResolveNone, in, hintsText(found))
			failed = true
		case len(act) > 1 && !all:
			a.actionDiagnostic(msgResolveMany, in, len(act), targetsText(act))
			failed = true
		default:
			for _, t := range act {
				if !slices.ContainsFunc(out, func(x wireless.Target) bool { return x.MAC == t.MAC }) {
					out = append(out, t)
				}
			}
		}
	}
	if failed {
		return nil, errNotFound
	}
	return out, nil
}

// planTargets plans each station: a kick where it is online, a block or
// unblock on every selected controller.
func (a *app) planTargets(ctx context.Context, kind action.Kind, targets []wireless.Target, ix *wireless.Index) ([]*change.Plan[action.State], error) {
	cfg, err := a.config(ctx)
	if err != nil {
		return nil, err
	}
	fleet, err := a.fleet(ctx, ix)
	if err != nil {
		return nil, err
	}
	now := a.env.Now().UTC()
	var plans []*change.Plan[action.State]
	for _, t := range targets {
		ctrls := fleet
		if kind == action.KindKick {
			ctrls = slices.DeleteFunc(slices.Clone(fleet), func(d device.Device) bool {
				return !slices.ContainsFunc(t.Online, func(c wireless.Controller) bool { return c.Host == d.Mgmt.String() })
			})
			if len(ctrls) == 0 {
				a.actionDiagnostic(msgNotOnline, t.MAC.H3C())
				return nil, errNotFound
			}
		}
		online := func(d device.Device) bool {
			return slices.ContainsFunc(t.Online, func(c wireless.Controller) bool { return c.Host == d.Mgmt.String() })
		}
		meta := change.Meta{
			ID:      fmt.Sprintf("%s-%s-%s", kind, now.Format("20060102T150405Z"), strings.ReplaceAll(t.MAC.H3C(), "-", "")),
			Author:  operator(a.env),
			Reason:  string(kind),
			Created: now,
		}
		batch, err := action.Batch(meta, kind, t.MAC, ctrls, online, cfg.Vendor())
		if err != nil {
			return nil, err
		}
		plans = append(plans, batch...)
	}
	if len(plans) == 0 {
		return nil, errNotFound
	}
	return plans, nil
}

// fleet returns the selected controllers: the configured ones, or, when
// none are configured, those present in the snapshot.
func (a *app) fleet(ctx context.Context, ix *wireless.Index) ([]device.Device, error) {
	cfg, err := a.config(ctx)
	if err != nil {
		return nil, err
	}
	devices, err := a.targets(ctx, cfg)
	if err == nil {
		if cfg.Snapshot != "" && ix != nil {
			devices = slices.DeleteFunc(devices, func(d device.Device) bool {
				return !slices.ContainsFunc(ix.Snapshots(), func(s *wireless.Snapshot) bool { return s.Controller.Host == d.Mgmt.String() })
			})
			if len(devices) == 0 {
				return nil, bootstrap.ErrNoTargets
			}
		}
		return devices, nil
	}
	if !errors.Is(err, bootstrap.ErrNoTargets) || ix == nil {
		return nil, err
	}
	var out []device.Device
	for _, s := range ix.Snapshots() {
		if d, ok := controllerDevice(s.Controller); ok {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return nil, err
	}
	return out, nil
}

// controllerDevice converts a controller seen in a snapshot to a device.
func controllerDevice(c wireless.Controller) (device.Device, bool) {
	addr, err := netip.ParseAddr(c.Host)
	if err != nil {
		return device.Device{}, false
	}
	return device.Device{ID: addr.String(), Name: c.Name, Mgmt: addr, Platform: h3c.Platform, Version: c.Version}, true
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
		return a.writeChangeResult(schemaAction, map[string]any{"plan_id": id, "steps": rows, "save": save, "selection": selection})
	}
	a.printf("计划 ID %s  保存启动配置 %t\n", id, save)
	if err := term.Printf(a.env.Stdout, msgPlanTitle, len(plans)); err != nil {
		return err
	}
	t := newTable(append(slices.Clone(headPlan), "逆向操作")...)
	for _, row := range rows {
		inverse := strings.Join(row.Rollback, " ; ")
		if inverse == "" {
			inverse = "不可逆"
		}
		t.add(row.Controller, row.MAC, row.Action, strings.Join(row.Commands, " ; "), row.Readback, inverse)
	}
	return t.render(a.env.Stdout)
}

func (a *app) renderAttempt(schemaAction string, rep bootstrap.AttemptReport) error {
	if a.json {
		return a.writeChangeResult(schemaAction, rep)
	}
	a.printf("执行 %s  计划 %s\n", rep.Execution, rep.Plan)
	for _, o := range rep.Outcomes {
		a.printf("%s  %s  %s  saved=%t  %v\n", o.Device.Label(), o.Plan, statusText(string(o.Record.Status)), o.Saved, o.Codes)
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

// readTargets reads one target per line; blank lines and "#" comments
// are skipped.
func readTargets(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cli: %w", err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(io.LimitReader(f, 1<<20))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("cli: %w", err)
	}
	return out, nil
}

func targetsText(ts []wireless.Target) string {
	parts := make([]string, 0, len(ts))
	for _, t := range ts {
		where := "-"
		if len(t.Online) > 0 {
			where = t.Online[0].Label()
		}
		parts = append(parts, t.MAC.H3C()+"@"+where)
	}
	return strings.Join(parts, ", ")
}

func hintsText(ts []wireless.Target) string {
	if len(ts) == 0 {
		return ""
	}
	return fmt.Sprintf(msgConflictHint, targetsText(ts))
}

func statusText(s string) string {
	if w, ok := outcomeWords[s]; ok {
		return w
	}
	return dash(s)
}
