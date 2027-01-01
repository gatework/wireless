package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/inspection"
)

const inspectionKeyWidth = 12

// Only the standalone command accepts human references. Both the public
// operation and all generated follow-ups still use exact object keys.
func targetFlags(cmd *cobra.Command, spec inspection.Spec) {
	f := cmd.Flags()
	if key := f.Lookup("device-key"); key != nil {
		delete(key.Annotations, cobra.BashCompOneRequiredFlag)
		key.Usage = msgInspectDeviceKey
		f.String("ac", "", flagInspectAC)
	}
	if key := f.Lookup("ap-key"); key != nil {
		delete(key.Annotations, cobra.BashCompOneRequiredFlag)
		key.Usage = msgInspectAPKey
		f.String("ap", "", flagInspectAP)
	}
	var name string
	switch spec.Name {
	case "controller.get":
		name, cmd.Example = "ac", controllerGetExamples
	case "ap.get":
		name, cmd.Example = "ap", apGetExamples
	case "client.diagnose", "client.associations", "auth.sessions", "service.check":
		name = "target"
	default:
		return
	}
	cmd.Use += " [" + f.Lookup(name).Usage + "]"
	cmd.Args = func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return nil
		}
		if len(args) > 1 || cmd.Flags().Changed(name) {
			return fmt.Errorf("%w: "+msgInspectOneValue, ncli.ErrUsage, name)
		}
		return cmd.Flags().Set(name, args[0])
	}
}

type inventoryRef struct {
	addr netip.Addr
	key  string
	id   int
}

func parseInventoryRef(cmd *cobra.Command, name string) (inventoryRef, error) {
	f := cmd.Flags().Lookup(name)
	if f == nil || !f.Changed {
		return inventoryRef{}, nil
	}
	s := f.Value.String()
	if ip, ok := inspect.InventoryAddress(s); ok {
		return inventoryRef{addr: ip}, nil
	}
	if len(s) == inspectionKeyWidth || len(s) == 64 {
		if _, err := hex.DecodeString(s); err == nil {
			return inventoryRef{key: strings.ToLower(s)}, nil
		}
	}
	if name == "ap" && len(s) <= 10 {
		if n, err := strconv.ParseUint(s, 10, 31); err == nil && n > 0 {
			return inventoryRef{id: int(n)}, nil
		}
	}
	return inventoryRef{}, fmt.Errorf("%w: --%s %s", ncli.ErrUsage, name, f.Usage)
}

func (ref inventoryRef) matches(key string, address netip.Addr) bool {
	return ref.key != "" && strings.HasPrefix(key, ref.key) || ref.addr.IsValid() && address.Unmap() == ref.addr
}

func (ref inventoryRef) matchesAP(ap inspect.AccessPoint) bool {
	return ref.id != 0 && ap.APID == ref.id || ref.matches(ap.Object.APKey, ap.Address)
}

func (a *app) resolveInspection(ctx context.Context, cmd *cobra.Command, rt inspection.Runtime, v *inspectionView) error {
	ac, err := parseInventoryRef(cmd, "ac")
	if err != nil {
		return err
	}
	ap, err := parseInventoryRef(cmd, "ap")
	if err != nil {
		return err
	}
	hasAP, hasAC := ap != (inventoryRef{}), ac != (inventoryRef{})
	if hasAP {
		v.ap = cmd.Flags().Lookup("ap").Value.String()
	}
	needDevice := slices.Contains(strings.Fields(v.spec.Required), "device_key") && v.args["device_key"] == nil && !hasAP
	if !v.auto && !needDevice && !hasAC && !hasAP {
		return nil
	}
	var rows []inspect.Controller
	if hasAC || needDevice || hasAP {
		rows, err = batchControllers(ctx, rt, v.args)
		if err != nil && !errors.Is(err, errIncomplete) {
			return err
		}
	}
	if hasAC || needDevice {
		if hasAC {
			rows = slices.DeleteFunc(rows, func(d inspect.Controller) bool { return !ac.matches(d.DeviceKey, d.Address) })
		}
		if len(rows) != 1 {
			return a.inspectionStopped(ctx, v.spec.Name, a.controllerChoices(rows, *v, ac))
		}
		v.args["device_key"] = rows[0].DeviceKey
	}
	if v.auto {
		id, err := a.inspectionBatch(ctx, rt, *v)
		if err != nil {
			return err
		}
		v.args["collection_id"] = id
	}
	if hasAP {
		return a.resolveAP(ctx, rt, *v, rows, ap)
	}
	return nil
}

const maxTargetChoices = 10

// Candidate evidence contains only stable keys. Addresses, AP states and
// other device text are for the interactive display, never the error payload.
type targetCandidates struct {
	Scope inspect.Scope       `json:"scope"`
	Rows  []inspect.ObjectRef `json:"rows"`
	Total int                 `json:"total"`
}

func (a *app) controllerChoices(rows []inspect.Controller, v inspectionView, ac inventoryRef) inspectionAdvice {
	env, _ := v.args["environment"].(string)
	id, _ := v.args["collection_id"].(string)
	g := inspectionAdvice{environment: env, field: "device_key", reason: "ambiguous_controller"}
	page := targetCandidates{Scope: inspect.Scope{Environment: env, CollectionID: id, Devices: len(rows), AuthorizedOnly: true},
		Total: len(rows), Rows: []inspect.ObjectRef{}}
	if len(rows) == 0 {
		g.reason = "controller_unavailable"
		g.explain(msgInspectNoAC)
	} else {
		g.explain(msgInspectChooseAC, len(rows), min(len(rows), maxTargetChoices))
		for _, row := range rows[:min(len(rows), maxTargetChoices)] {
			args := maps.Clone(v.args)
			args["device_key"] = row.DeviceKey
			page.Rows = append(page.Rows, inspect.ObjectRef{Kind: "controller", DeviceKey: row.DeviceKey})
			g.explain(msgInspectACPick, addrCell(row.Address))
			g.read(msgHistoryNext, a.candidateArgs(v, args, id)...)
		}
	}
	g.page = page
	if ac.addr.IsValid() {
		g.read(msgBatchGuide, "inspect", "controller", "list", "--mgmt-ip", ac.addr.String())
	} else if ac.key == "" {
		g.read(msgBatchGuide, "inspect", "controller", "list")
	}
	return g
}

// Match within the selected collection. A result page of size one is not
// evidence of uniqueness, and an incomplete AP table can hide another match.
func (a *app) resolveAP(ctx context.Context, rt inspection.Runtime, v inspectionView, controllers []inspect.Controller, ref inventoryRef) error {
	item := inspection.AccessPointList(ref.matchesAP).Operation(rt)
	reg, err := op.NewRegistry([]op.Operation{item})
	if err != nil {
		return err
	}
	q := map[string]any{"limit": maxTargetChoices}
	for _, k := range []string{"environment", "collection_id", "device_key"} {
		if val, ok := v.args[k]; ok {
			q[k] = val
		}
	}
	doc, err := reg.Call(ctx, item.ID, q, nil)
	if err != nil {
		return err
	}
	p, ok := doc["result"].(inspect.Page[inspect.AccessPoint])
	if ok && len(p.Gaps) == 0 && p.Total == 1 && len(p.Rows) == 1 {
		obj := p.Rows[0].Object
		if obj.APKey != "" && obj.DeviceKey != "" {
			v.args["ap_key"], v.args["device_key"] = obj.APKey, obj.DeviceKey
			return nil
		}
	}
	if !ok {
		return a.discoveryUnavailable(ctx, v, doc, "ap_key")
	}
	return a.inspectionStopped(ctx, v.spec.Name, a.apChoices(p, controllers, v))
}

func (a *app) apChoices(p inspect.Page[inspect.AccessPoint], controllers []inspect.Controller, v inspectionView) inspectionAdvice {
	g := inspectionAdvice{environment: p.Scope.Environment, field: "ap_key", reason: "ambiguous_ap"}
	page := targetCandidates{Scope: p.Scope, Total: p.Total, Rows: []inspect.ObjectRef{}}
	switch {
	case len(p.Gaps) > 0:
		g.reason = p.Gaps[0]
		for _, gap := range p.Gaps {
			g.explain(msgSavedGaps, inspectionReason(gap))
		}
		g.explain(msgInspectAPUnknown)
	case p.Total == 0:
		g.reason = "ap_unobserved"
		g.explain(msgInspectNoAP)
	default:
		g.explain(msgInspectChooseAP, p.Total, len(p.Rows))
		addresses := make(map[string]netip.Addr, len(controllers))
		for _, d := range controllers {
			addresses[d.DeviceKey] = d.Address
		}
		v.ap = "" // Each candidate now has both exact keys.
		for _, row := range p.Rows {
			args := maps.Clone(v.args)
			args["device_key"], args["ap_key"] = row.Object.DeviceKey, row.Object.APKey
			next := a.candidateArgs(v, args, p.Scope.CollectionID)
			page.Rows = append(page.Rows, row.Object)
			g.explain(msgInspectAPPick, addrCell(addresses[row.Object.DeviceKey]), intCell(row.APID), addrCell(row.Address), row.State)
			g.read(msgHistoryNext, next...)
		}
	}
	list := savedDevice([]string{"inspect", "ap", "list", "--collection-id", p.Scope.CollectionID}, p.Scope)
	g.read(msgInspectAPList, list...)
	g.page = page
	return g
}
