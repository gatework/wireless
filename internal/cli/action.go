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
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/change"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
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

func (a *app) changeCommand() *cobra.Command {
	var ledger string
	parent := &cobra.Command{Use: "change", Short: "规划、审阅、执行及复核终端变更"}
	parent.PersistentFlags().StringVar(&ledger, "journal", "", "计划和执行记录根目录")
	plan := &cobra.Command{Use: "plan", Short: "解析目标并保存有序计划"}
	for _, kind := range []action.Kind{action.KindKick, action.KindBlock, action.KindUnblock} {
		var all, save bool
		var file string
		cmd := &cobra.Command{Use: string(kind) + " <MAC|IP|账号>...", Short: map[action.Kind]string{action.KindKick: shortKick, action.KindBlock: shortBlockAdd, action.KindUnblock: shortBlockDel}[kind], Args: cobra.ArbitraryArgs, RunE: func(cmd *cobra.Command, args []string) error {
			return a.planAction(cmd.Context(), ledger, kind, args, all, file, save)
		}}
		cmd.Flags().BoolVar(&all, "all", false, flagAll)
		cmd.Flags().StringVarP(&file, "file", "f", "", flagFile)
		if kind != action.KindKick {
			cmd.Flags().BoolVar(&save, "save", false, flagSave)
		}
		plan.AddCommand(cmd)
	}
	show, applyCmd, verify := a.showStationChange(&ledger), a.applyStationChange(&ledger), a.verifyStationChange(&ledger)
	for _, c := range []*cobra.Command{show, applyCmd, verify} {
		c.PreRunE = func(cmd *cobra.Command, _ []string) error {
			for _, flag := range []string{"select", "exclude", "snapshot", "live"} {
				if cmd.Flags().Changed(flag) {
					return fmt.Errorf("%w: 范围与证据已在 change plan 中确定，不能指定 --%s", ncli.ErrUsage, flag)
				}
			}
			return nil
		}
	}
	parent.AddCommand(plan, show, applyCmd, verify)
	return parent
}

func (a *app) showStationChange(ledger *string) *cobra.Command {
	show := &cobra.Command{Use: "show PLAN_ID|EXECUTION_ID", Short: "审阅计划或执行证据", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		a.offline = true // reviewing stored evidence requires no credentials
		cfg, err := a.config(ctx)
		if err != nil {
			return err
		}
		root := cmp.Or(*ledger, cfg.JournalDir)
		if evidence.Digest(args[0]).Valid() {
			review, err := bootstrap.LoadPlans(ctx, root, args[0], cfg.Vendor())
			if err != nil {
				return err
			}
			return a.renderPlans(args[0], review.Plans, review.Save, review.Selection)
		}
		at, err := journal.OpenAttempt(ctx, root, args[0])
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
		rep, err := bootstrap.ReadAttempt(ctx, st, at, review)
		if err != nil {
			return err
		}
		return a.renderAttempt(rep)
	}}
	return show
}

func (a *app) applyStationChange(ledger *string) *cobra.Command {
	var confirm string
	applyCmd := &cobra.Command{Use: "apply PLAN_ID", Short: "确认计划摘要后执行", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		if err := ncli.ConfirmDigest(evidence.Digest(args[0]), confirm); err != nil {
			if errors.Is(err, evidence.ErrInvalid) {
				return fmt.Errorf("%w: PLAN_ID 和 --confirm 需要完整摘要", ncli.ErrUsage)
			}
			return err
		}
		cfg, err := a.config(ctx)
		if err != nil {
			return err
		}
		root := cmp.Or(*ledger, cfg.JournalDir)
		review, err := bootstrap.LoadPlans(ctx, root, args[0], cfg.Vendor())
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
		at, err := journal.StartAttempt(ctx, root, args[0])
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(a.env.Stderr, "执行 ID", at.ID); err != nil {
			return err
		}
		rep, runErr := bootstrap.ExecuteStations(ctx, st, at, review, cfg.Vendor(), d, a.env.Now)
		if err := a.renderAttempt(rep); err != nil {
			return err
		}
		return stationOutcome(rep, runErr)
	}}
	applyCmd.Flags().StringVar(&confirm, "confirm", "", "必填，须与所审计划的完整 ID 一致")
	return applyCmd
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

func (a *app) verifyStationChange(ledger *string) *cobra.Command {
	verify := &cobra.Command{Use: "verify EXECUTION_ID", Short: "只读复核各控制器的黑名单或终端会话", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		cfg, err := a.config(ctx)
		if err != nil {
			return err
		}
		root := cmp.Or(*ledger, cfg.JournalDir)
		at, err := journal.OpenAttempt(ctx, root, args[0])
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
			if err := a.emitJSON(map[string]any{"execution_id": at.ID, "plan_id": at.Plan, "steps": proofs}); err != nil {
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
	}}
	return verify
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
		selection.Snapshot = filepath.Base(filepath.Dir(cfg.Snapshot))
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
	return a.renderPlans(id, plans, save, selection)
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

func (a *app) renderPlans(id string, plans []*change.Plan[action.State], save bool, selection bootstrap.StationSelection) error {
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
		return a.emitJSON(map[string]any{"plan_id": id, "steps": rows, "save": save, "selection": selection})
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

func (a *app) renderAttempt(rep bootstrap.AttemptReport) error {
	if a.json {
		return a.emitJSON(rep)
	}
	a.printf("执行 %s  计划 %s\n", rep.Execution, rep.Plan)
	for _, o := range rep.Outcomes {
		a.printf("%s  %s  %s  saved=%t  %v\n", o.Device.Label(), o.Plan, statusText(string(o.Record.Status)), o.Saved, o.Codes)
	}
	return nil
}

// listBlacklist reads the static blacklist of every selected controller
// and flags entries missing on some of them: a station blocked on one
// controller can still join through another.
func (a *app) listBlacklist(ctx context.Context) error {
	cfg, err := a.config(ctx)
	if err != nil {
		return err
	}
	targets, err := a.targets(ctx, cfg)
	if err != nil {
		return err
	}
	dialer, err := cfg.Dialer(ctx)
	if err != nil {
		return err
	}
	return a.blacklist(ctx, targets, dialer, cfg.Vendor())
}

func (a *app) blacklist(ctx context.Context, targets []device.Device, dialer ops.Dialer, vendor *h3c.Vendor) error {
	on := map[wireless.MAC][]string{}
	var order []wireless.MAC
	read, unknown := []string{}, []string{}
	for _, d := range targets {
		var entries []wireless.BlockedMAC
		opErr, closeErr := dialer.Open(ctx, d, func(ctx context.Context, s ops.Session) error {
			c, err := s.Collect(ctx, []string{h3c.CommandStaticBlacklist})
			if err != nil {
				return err
			}
			o, ok := c.Answer(h3c.CommandStaticBlacklist)
			if !ok {
				return errIncomplete
			}
			entries, err = vendor.StaticBlacklist(ctx, o)
			return err
		})
		if err := errors.Join(opErr, closeErr); err != nil {
			fmt.Fprintf(a.env.Stderr, msgListFailed, d.Label(), failureText(err))
			unknown = append(unknown, d.ID)
			continue
		}
		read = append(read, d.ID)
		for _, e := range entries {
			if on[e.MAC] == nil {
				order = append(order, e.MAC)
			}
			on[e.MAC] = append(on[e.MAC], d.ID)
		}
	}
	absent := map[wireless.MAC][]string{}
	for _, mac := range order {
		absent[mac] = slices.DeleteFunc(slices.Clone(read), func(id string) bool { return slices.Contains(on[mac], id) })
	}
	if a.json {
		if err := a.emitJSON(map[string]any{"controllers": len(targets), "answered": read, "unknown": unknown, "entries": on, "absent": absent}); err != nil {
			return err
		}
	} else {
		a.printf(msgBlacklist, len(order), len(read), len(targets))
		t := newTable(headBlacklist...)
		for _, m := range order {
			state := msgConsistent
			if len(on[m]) < len(targets) {
				state = fmt.Sprintf(msgPartialBlock, len(on[m]), len(absent[m]), len(unknown))
			}
			t.add(m.H3C(), state, strings.Join(on[m], ", "))
		}
		if err := t.render(a.env.Stdout); err != nil {
			return err
		}
	}
	if len(unknown) > 0 {
		return errIncomplete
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
