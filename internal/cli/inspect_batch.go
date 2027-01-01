package cli

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/inspection"
)

// The standalone CLI can discover a batch. The native operation schema
// and linked command still require an explicit, immutable collection.
func (a *app) inspectGuidance(cmd *cobra.Command, spec inspection.Spec) {
	if f := cmd.Flags().Lookup("collection-id"); f != nil {
		delete(f.Annotations, cobra.BashCompOneRequiredFlag)
		f.Usage = batchFlag
		cmd.Long = cmd.Short + "\n" + batchHelp
	}
	targetFlags(cmd, spec)
	switch spec.Name {
	case "controller.list":
		cmd.Long = cmd.Short + "\n" + controllerHelp
		cmd.Example = controllerExamples
	case "ap.list":
		cmd.Example = batchAPExamples
	case "risk.compare":
		for _, pair := range [][2]string{{"before", "after"}, {"after", "before"}} {
			flag := cmd.Flags().Lookup(pair[0])
			delete(flag.Annotations, cobra.BashCompOneRequiredFlag)
			ncli.SetFlagContract(flag, ncli.FlagContract{Requires: []string{pair[1]}})
		}
		cmd.Long = cmd.Short + "\n" + compareHelp
		cmd.Example = compareExamples
	}
	cmd.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
		if issue, ok := ncli.FlagIssue(err); ok {
			switch issue.Field {
			case "ac", "ap", "device-key", "ap-key", "target", "collection-id":
				return a.inspectionFlagError(c, issue.Field)
			}
		}
		return c.Parent().FlagErrorFunc()(c, err)
	})
	cmd.PreRunE = func(cmd *cobra.Command, _ []string) error {
		return a.validateInspectionFlags(cmd, spec)
	}
}

func (a *app) validateInspectionFlags(cmd *cobra.Command, spec inspection.Spec) error {
	for _, pair := range [][2]string{{"ac", "device-key"}, {"ac", "mgmt-ip"}, {"ap", "ap-key"}} {
		if cmd.Flags().Changed(pair[0]) && cmd.Flags().Changed(pair[1]) {
			return fmt.Errorf("%w: "+msgInspectConflicting, ncli.ErrUsage, pair[0], pair[1])
		}
	}
	for _, name := range []string{"ap-ip", "mgmt-ip"} {
		if f := cmd.Flags().Lookup(name); f != nil && f.Changed {
			if _, ok := inspect.InventoryAddress(f.Value.String()); !ok {
				return a.inspectionFlagError(cmd, name)
			}
		}
	}
	if err := a.inspectRiskFlags(cmd, spec.Name); err != nil {
		return err
	}
	if f := cmd.Flags().Lookup("target"); f != nil && f.Changed {
		macOnly := spec.Name == "auth.sessions" || spec.Name == "service.check"
		if _, err := inspect.ExactTarget(f.Value.String(), macOnly); err != nil {
			return a.inspectionFlagError(cmd, "target")
		}
	}
	if spec.Name == "risk.compare" && !cmd.Flags().Changed("before") && !cmd.Flags().Changed("after") {
		// An offset must stay bound to the pair from the first page.
		if offset, _ := cmd.Flags().GetInt("offset"); offset > 0 {
			return a.inspectionFlagError(cmd, "before")
		}
		return nil
	}
	for field := range strings.FieldsSeq(spec.Required) {
		name := strings.ReplaceAll(field, "_", "-")
		if !cmd.Flags().Changed(name) && (field == "collection_id" || field == "device_key" || field == "ap_key" && cmd.Flags().Changed("ap")) {
			continue
		}
		if strings.TrimSpace(cmd.Flags().Lookup(name).Value.String()) == "" {
			return a.inspectionFlagError(cmd, name)
		}
	}
	return nil
}

func (a *app) inspectRiskFlags(cmd *cobra.Command, name string) error {
	flags := cmd.Flags()
	if name == "collection.resolve" {
		name = flags.Lookup("operation").Value.String()
		if len(inspect.PrimaryDimensions(name, "")) == 0 {
			return a.inspectionFlagError(cmd, "operation")
		}
	}
	if flags.Changed("rule") {
		if name == "risk.compare" {
			name = "risk.list"
		}
		if len(inspect.PrimaryDimensions(name, flags.Lookup("rule").Value.String())) == 0 {
			return a.inspectionFlagError(cmd, "rule")
		}
	}
	if flags.Changed("confirmation") {
		v := flags.Lookup("confirmation").Value.String()
		if v != inspect.ConfirmationObserved && v != inspect.ConfirmationNeedsVerification {
			return a.inspectionFlagError(cmd, "confirmation")
		}
	}
	return nil
}

func (a *app) inspectionArgumentError(cmd *cobra.Command, err error) error {
	if issue, ok := term.IssueOf(err); ok && issue.Field != "" {
		name := strings.ReplaceAll(issue.Field, "_", "-")
		if cmd.Flags().Lookup(name) != nil {
			return a.inspectionFlagError(cmd, name)
		}
	}
	return fmt.Errorf("%w: %s", ncli.ErrUsage, cmd.CommandPath())
}

func (a *app) inspectionFlagError(cmd *cobra.Command, name string) error {
	reason := cmd.Flags().Lookup(name).Usage
	next := []string{"inspect", "controller", "list"}
	switch name {
	case "operation", "ap-id", "ap-ip", "mgmt-ip", "confirmation", "target", "limit", "offset", "radio-id", "severity", "rule", "environment":
		return fmt.Errorf("%w: --%s %s", ncli.ErrUsage, name, reason)
	case "before", "after":
		reason = msgCompareIDs
		next[1] = "assessment"
	case "collection-id":
		reason = msgBatchInvalid
	case "ac", "device-key":
		reason = msgDeviceKeyRequired
	case "ap", "ap-key":
		reason = msgAPKeyRequired
		if !cmd.Flags().Changed("device-key") && !cmd.Flags().Changed("ac") {
			reason += msgInspectControllers
		}
		next[1] = "ap"
		for _, flag := range []string{"collection-id", "device-key", "ac"} {
			if cmd.Flags().Changed(flag) {
				next = append(next, "--"+flag, cmd.Flags().Lookup(flag).Value.String())
			}
		}
	}
	return fmt.Errorf("%w: --%s %s"+msgBatchSee, ncli.ErrUsage, name, reason, a.nextCommand(next...))
}

// Page discovery independently of the requested result page. Reject a
// changed scope rather than treating the first 100 controllers as the fleet.
func batchControllers(ctx context.Context, rt inspection.Runtime, args map[string]any) ([]inspect.Controller, error) {
	item := inspection.ControllerList().Operation(rt)
	reg, err := op.NewRegistry([]op.Operation{item})
	if err != nil {
		return nil, err
	}
	query := map[string]any{"limit": 100}
	for _, k := range []string{"environment", "device_key"} {
		if v, ok := args[k]; ok {
			query[k] = v
		}
	}
	var rows []inspect.Controller
	total := -1
	for {
		doc, err := reg.Call(ctx, item.ID, query, nil)
		if err != nil {
			return nil, err
		}
		page, ok := doc["result"].(inspect.Page[inspect.Controller])
		if !ok || total >= 0 && page.Total != total || page.Offset != len(rows) {
			return nil, errIncomplete
		}
		// Keep subsequent discovery and replay reads on this environment,
		// even if a caller changes the active environment between pages.
		if total < 0 {
			query["environment"], args["environment"] = page.Scope.Environment, page.Scope.Environment
		}
		total = page.Total
		if len(rows) > 0 && len(page.Rows) > 0 && rows[len(rows)-1].DeviceKey >= page.Rows[0].DeviceKey {
			return nil, errIncomplete
		}
		rows = append(rows, page.Rows...)
		if page.NextOffset == 0 {
			break
		}
		query["offset"] = page.NextOffset
	}
	if len(rows) != total {
		return nil, errIncomplete
	}
	return rows, nil
}

func (a *app) candidateArgs(v inspectionView, args map[string]any, id string) []string {
	next := batchArgs(v.spec, args, id)
	if v.ap != "" {
		next = append(next, "--ap", v.ap)
	}
	if a.verbose {
		next = append(next, "--verbose")
	}
	return next
}

// Resolve coverage before paging, independently of human AC/AP selectors
// and the result offset. A single visible candidate can still be incomplete.
func (a *app) inspectionBatch(ctx context.Context, rt inspection.Runtime, v inspectionView) (string, error) {
	item := inspection.CollectionResolve().Operation(rt)
	reg, err := op.NewRegistry([]op.Operation{item})
	if err != nil {
		return "", err
	}
	query := map[string]any{"operation": v.spec.Name, "limit": 100}
	for _, k := range []string{"environment", "device_key", "rule"} {
		if value, ok := v.args[k]; ok {
			query[k] = value
		}
	}
	doc, err := reg.Call(ctx, item.ID, query, nil)
	if err != nil {
		return "", err
	}
	p, ok := doc["result"].(inspect.Page[inspect.CollectionChoice])
	if !ok {
		return "", a.discoveryUnavailable(ctx, v, doc, "collection_id")
	}
	if p.Total == 1 && len(p.Rows) == 1 && p.Rows[0].Recommended {
		v.args["environment"] = p.Scope.Environment
		return p.Rows[0].CollectionID, nil
	}
	return "", a.inspectionStopped(ctx, v.spec.Name, a.batchChoices(v, p))
}

func (a *app) batchChoices(v inspectionView, p inspect.Page[inspect.CollectionChoice]) inspectionAdvice {
	g := inspectionAdvice{environment: p.Scope.Environment, field: "collection_id", reason: "observation_unavailable", page: p}
	if len(p.Gaps) > 0 {
		g.reason = p.Gaps[0]
		g.explain(msgBatchPartial)
		for _, gap := range p.Gaps {
			g.explain(msgSavedGaps, inspectionReason(gap))
		}
	}
	if slices.Contains(p.Gaps, "roaming_history_required") {
		if p.Scope.DeviceKey == "" && v.args["ap_key"] == nil && v.ap == "" {
			g.read(msgInspectRoaming, "roam")
		}
		return g
	}
	if slices.Contains(p.Gaps, "fleet_scope_required") {
		g.read(msgAssessmentCoverage, savedDevice([]string{"coverage"}, p.Scope)...)
		return g
	}
	key := p.Scope.DeviceKey
	switch {
	case len(p.Rows) == 0:
		g.explain(msgBatchNone)
	case p.Scope.Operation == "ap.peers":
		key = "" // The peer lookup covers all authorized controllers.
		g.explain(msgPeerBatch, p.Scope.Devices)
	default:
		g.explain(msgBatchChoose, p.Scope.Devices)
	}
	for _, c := range p.Rows {
		g.explain(msgBatchCandidate, batchTime(c), c.Devices, batchOrigin(c))
		g.read(msgHistoryNext, a.candidateArgs(v, v.args, c.CollectionID)...)
	}
	if p.NextOffset > 0 {
		g.read(msgHistoryMore, append(collectionArgs(p.Scope), "--offset", strconv.Itoa(p.NextOffset), "--limit", strconv.Itoa(p.Limit))...)
	}
	g.read(msgBatchGuide, savedDevice([]string{"inspect", "controller", "list"}, inspect.Scope{DeviceKey: key})...)
	return g
}

func (a *app) roamingHint(scope inspect.Scope) {
	// roam has no device-key selector. Never silently widen a follow-up.
	if scope.DeviceKey == "" && scope.APKey == "" {
		a.printf(msgInspectRoaming, a.nextCommand("roam"))
	}
}

func (a *app) batchHint(deviceKey string) {
	args := []string{"inspect", "controller", "list"}
	if deviceKey != "" {
		args = append(args, "--device-key", deviceKey)
	}
	a.printf(msgBatchGuide, a.nextCommand(args...))
}

// Only emit flags declared by this read. Keep selectors and environment
// through nextCommand, and never synthesize a live read.
func batchArgs(spec inspection.Spec, args map[string]any, id string) []string {
	group, action, _ := strings.Cut(spec.Name, ".")
	out := []string{"inspect", group, action}
	if id != "" {
		out = append(out, "--collection-id", id)
	}
	for _, field := range spec.Fields() {
		if field == "collection_id" {
			continue
		}
		v, ok := args[field]
		if !ok {
			continue
		}
		flag := "--" + strings.ReplaceAll(field, "_", "-")
		switch x := v.(type) {
		case bool:
			if x {
				out = append(out, flag)
			}
		case int:
			out = append(out, flag, strconv.Itoa(x))
		case string:
			out = append(out, flag, x)
		}
	}
	return out
}
