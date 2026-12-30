package cli

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/inspect"
)

func batchTime(c inspect.CollectionChoice) string {
	return (&observationRange{first: c.FirstObservedAt, last: c.LastObservedAt}).text()
}

func batchOrigin(c inspect.CollectionChoice) string {
	if c.Fallback {
		return msgBatchFallback
	}
	if len(c.Missing) > 0 {
		return msgBatchIncomplete
	}
	for _, reason := range c.Reasons {
		if reason != "multiple_collections" {
			return inspectionReason(reason)
		}
	}
	return msgBatchUsable
}

func (a *app) inspectionKey(key string) string {
	if a.verbose {
		return dash(key)
	}
	if len(key) == 64 {
		return key[:inspectionKeyWidth]
	}
	return dash(key)
}

func (a *app) renderInventory(v inspectionView, doc map[string]any) error {
	switch p := doc["result"].(type) {
	case inspect.Page[inspect.Coverage]:
		return a.renderCoverage(v, p)
	case inspect.Page[inspect.Redundancy]:
		return a.renderRedundancy(v, p)
	case inspect.Page[inspect.CollectionChoice]:
		return a.renderCollections(v, p)
	case inspect.Page[inspect.RiskGroup]:
		t := newTable(headRiskSummary...)
		for _, r := range p.Rows {
			t.add(firstNonEmpty(severityWords[r.Severity], r.Severity), inspectConfirmation[r.Confirmation], strconv.Itoa(r.Count), dash(shiftRules[assess.RuleID(r.Rule)].title), r.Rule)
		}
		return renderBatch(a, v, msgRiskSummary, p, t)
	case inspect.Page[inspect.APPeer]:
		return a.renderAPPeers(v, p)
	case inspect.Page[inspect.Controller]:
		if v.spec.Name == "controller.list" {
			return a.controllerBatches(p)
		}
		t := newTable(headInspectAC...)
		for _, r := range p.Rows {
			t.add(addrCell(r.Address), a.inspectionKey(r.DeviceKey), optionalInt(r.APs), optionalInt(r.Clients), optionalInt(r.Capacity), optionalInt(r.Remaining))
		}
		return renderBatch(a, v, msgBatchAC, p, t)
	case inspect.Page[inspect.AccessPoint]:
		t := newTable(headInspectAP...)
		for _, r := range p.Rows {
			t.add(a.inspectionKey(r.Object.DeviceKey), intCell(r.APID), addrCell(r.Address), r.State, strconv.Itoa(r.Radios), optionalInt(r.Clients), a.inspectionKey(r.Object.APKey))
		}
		if err := renderBatch(a, v, msgBatchAPs, p, t); err != nil {
			return err
		}
		if v.spec.Name == "ap.list" && !p.Scope.InventoryOnly && len(p.Rows) > 0 && onlyClientGaps(p.EvidenceIssues) {
			args := maps.Clone(v.args)
			args["inventory_only"] = true
			next := a.candidateArgs(v, args, p.Scope.CollectionID)
			a.printf(msgAPInventoryOnly, a.nextCommand(next...))
		}
		if p.Unique != nil && p.Total > 1 && len(p.Rows) > 0 {
			a.printf(msgMultipleAPMatches)
		}
		if len(p.Rows) > 0 && (p.Unique == nil || *p.Unique) {
			a.apFollowUps(v.spec.Name, p.Scope, p.Rows[0].Object)
		}
		return nil
	case inspect.Page[inspect.Radio]:
		t := newTable(headInspectRadio...)
		for _, r := range p.Rows {
			state := "-"
			if r.Up != nil {
				state = "Down"
				if *r.Up {
					state = "Up"
				}
			}
			t.add(a.inspectionKey(r.Object.DeviceKey), a.inspectionKey(r.Object.APKey), intCell(r.Object.RadioID), dash(r.Band), state, optionalInt(r.Channel), optionalInt(r.Bandwidth), optionalInt(r.Usage), optionalInt(r.Noise))
		}
		return renderBatch(a, v, msgBatchRadios, p, t)
	default:
		return a.renderNetworkRows(v, doc)
	}
}

func onlyClientGaps(issues []inspect.EvidenceIssue) bool {
	for _, issue := range issues {
		if issue.Dimension != wireless.DimensionClients {
			return false
		}
	}
	return len(issues) > 0
}

func (a *app) apFollowUps(name string, scope inspect.Scope, obj inspect.ObjectRef) {
	if obj.APKey == "" || obj.DeviceKey == "" {
		return
	}
	list := func(group string) string {
		return a.nextCommand("inspect", group, "list", "--collection-id", scope.CollectionID, "--device-key", obj.DeviceKey, "--ap-key", obj.APKey)
	}
	if name == "ap.list" {
		args := []string{"inspect", "ap", "get", a.inspectionKey(obj.APKey), "--collection-id", scope.CollectionID}
		a.printf(msgInspectAPGet, a.nextCommand(savedDevice(args, scope)...))
		a.printf(msgBatchRadio, list("radio"))
		return
	}
	a.printf(msgInspectRadios, list("radio"))
	a.printf(msgInspectClients, list("client"))
	a.printf(msgInspectBSS, list("bss"))
}

func (a *app) batchGaps(gaps []string) {
	if len(gaps) > 0 {
		a.printf(msgBatchPartial)
	}
	for _, code := range gaps {
		a.printf(msgSavedGaps, inspectionReason(code))
	}
}

func renderBatch[T any](a *app, v inspectionView, title string, p inspect.Page[T], t *table) error {
	scope := p.Scope
	var window observationRange
	dims := inspect.PrimaryDimensions(v.spec.Name, p.Scope.Rule)
	for _, ref := range p.Observations {
		if len(dims) == 0 || slices.Contains(dims, ref.Dimension) {
			window.add(ref.ObservedAt)
		}
	}
	source := msgBatchFixed
	if v.auto {
		source = msgBatchAuto
	}
	a.printf(msgBatchHeader, title, p.Total, len(p.Rows))
	a.printf(msgBatchSource, source, scope.CollectionID, window.text())
	a.printf(msgSavedScope, scope.Environment, scope.Devices, p.Offset, p.Limit)
	a.batchGaps(p.Gaps)
	if scope.Rule == string(health.RulePingPong) && slices.Contains(p.Gaps, "roaming_history_required") {
		a.roamingHint(scope)
		return nil
	}
	filters := maps.Clone(v.args)
	delete(filters, "limit")
	delete(filters, "offset")
	args := batchArgs(v.spec, filters, scope.CollectionID)
	if a.verbose {
		args = append(args, "--verbose")
	}
	if len(p.Rows) == 0 {
		if p.Total == 0 && (v.spec.Name == "client.associations" || v.spec.Name == "client.diagnose") {
			if _, err := inspect.ExactTarget(scope.Target, true); err == nil && scope.Target != "" {
				a.printf(msgInspectSessions, a.nextCommand(savedDevice([]string{"inspect", "auth", "sessions", "--collection-id", scope.CollectionID, "--target", scope.Target}, scope)...))
			}
		}
		switch {
		case p.Total > 0:
			savedPage(a, args, p)
		case len(p.Gaps) > 0:
			a.printf(msgBatchNoRows)
			a.batchHint(scope.DeviceKey)
		default:
			a.printf(msgBatchEmpty)
		}
		return nil
	}
	if err := t.render(a.env.Stdout); err != nil {
		return err
	}
	if !a.verbose && v.spec.Name != "risk.summary" && !strings.HasPrefix(v.spec.Name, "config.") && !strings.HasSuffix(v.spec.Name, ".check") {
		a.printf(msgBatchKeys)
	}
	if p.NextOffset > 0 {
		savedPage(a, args, p)
	}
	return nil
}

func (a *app) controllerBatches(p inspect.Page[inspect.Controller]) error {
	a.printf(msgBatchController, p.Total, len(p.Rows))
	a.printf(msgSavedScope, p.Scope.Environment, p.Scope.Devices, p.Offset, p.Limit)
	a.batchGaps(p.Gaps)
	args := savedDevice([]string{"inspect", "controller", "list"}, p.Scope)
	if p.Scope.MgmtIP != "" {
		args = append(args, "--mgmt-ip", p.Scope.MgmtIP)
		if len(p.Rows) == 1 && p.Total == 1 {
			p.Scope.DeviceKey = p.Rows[0].DeviceKey
		}
	}
	if a.verbose {
		args = append(args, "--verbose")
	}
	if len(p.Rows) == 0 && p.Total > 0 {
		savedPage(a, args, p)
		return nil
	}
	choices := inspect.CollectionChoices(p.Rows, "controller.get", "")
	labels := map[string]string{}
	for i, c := range choices {
		labels[c.CollectionID] = strconv.Itoa(i + 1)
	}
	t := newTable(headInspectControllers...)
	for _, row := range p.Rows {
		cells := make(map[evidence.Dimension]string)
		for _, d := range row.Dimensions {
			label := labels[d.CollectionID]
			if label != "" && d.Fallback {
				label += "*"
			}
			cells[d.Dimension] = label
		}
		t.add(addrCell(row.Address), a.inspectionKey(row.DeviceKey), dash(cells[wireless.DimensionAccessPoints]), dash(cells[wireless.DimensionClients]), dash(cells[wireless.DimensionBSS]), dash(cells[wireless.DimensionDot1X]), dash(cells[wireless.DimensionMAC]), dash(cells[wireless.DimensionConfiguration]), dash(cells[wireless.DimensionConflicts]), dash(cells[wireless.DimensionBlocked]))
	}
	if err := t.render(a.env.Stdout); err != nil {
		return err
	}
	for i, c := range choices {
		a.printf(msgBatchRef, i+1, c.CollectionID, batchTime(c))
	}
	if !a.verbose {
		a.printf(msgBatchVerbose)
	}
	if p.NextOffset > 0 {
		savedPage(a, args, p)
	}
	if len(choices) == 0 {
		a.printf(msgBatchNone)
		if p.Scope.DeviceKey == "" {
			a.printf(msgBatchStatus, a.nextCommand("status"))
		}
	}
	if p.Scope.MgmtIP != "" && p.Scope.DeviceKey == "" {
		return nil
	}
	for _, c := range inspect.CollectionChoices(p.Rows, "ap.list", "") {
		a.printf(msgBatchFirst, a.nextCommand(savedDevice([]string{"inspect", "ap", "list", "--collection-id", c.CollectionID}, p.Scope)...))
	}
	return nil
}

func (a *app) renderNetworkRows(v inspectionView, doc map[string]any) error {
	switch p := doc["result"].(type) {
	case inspect.Page[inspect.BSS]:
		t := newTable(headInspectBSS...)
		for _, r := range p.Rows {
			t.add(a.inspectionKey(r.Object.DeviceKey), a.inspectionKey(r.Object.APKey), intCell(r.Object.RadioID), dash(r.BSSID), optionalInt(r.VLAN))
		}
		return renderBatch(a, v, msgBatchBSS, p, t)
	case inspect.Page[inspect.Client]:
		t := newTable(headInspectClients...)
		for _, r := range p.Rows {
			t.add(a.inspectionKey(r.Object.DeviceKey), a.inspectionKey(r.Object.APKey), intCell(r.Object.RadioID), dash(r.Object.MAC), addrCell(r.IPv4), addrCell(r.IPv6), optionalInt(r.VLAN), optionalInt(r.Signal), dash(r.Access))
		}
		if err := renderBatch(a, v, msgBatchClients, p, t); err != nil {
			return err
		}
		if v.spec.Name == "client.associations" && p.Scope.Target != "" && len(p.Rows) > 0 {
			args := []string{"inspect", "client", "diagnose", "--collection-id", p.Scope.CollectionID, "--target", p.Scope.Target}
			a.printf(msgInspectDiagnose, a.nextCommand(savedDevice(args, p.Scope)...))
		}
		return nil
	case inspect.Page[inspect.AuthSession]:
		t := newTable(headInspectAuth...)
		for _, r := range p.Rows {
			t.add(a.inspectionKey(r.Object.DeviceKey), dash(r.Object.MAC), r.Authenticator, optionalInt(r.InitialVLAN), optionalInt(r.AuthorizedVLAN), firstNonEmpty(inspectSessionWords[r.SessionStatus], r.SessionStatus))
		}
		return renderBatch(a, v, msgBatchAuth, p, t)
	case inspect.Page[inspect.Finding]:
		t := newTable(headInspectRisk...)
		for _, r := range p.Rows {
			t.add(a.inspectionKey(r.Object.DeviceKey), a.comparisonObject(r.Object), firstNonEmpty(severityWords[r.Severity], r.Severity), inspectConfirmation[r.Confirmation], dash(shiftRules[assess.RuleID(r.Rule)].title), r.Rule)
		}
		if err := renderBatch(a, v, msgBatchRisk, p, t); err != nil {
			return err
		}
		// AP keys in the table are shortened. Keep the full identity, both
		// ends of the authorized scope and this exact batch in the drill-down.
		for i, row := range p.Rows {
			obj := row.Object
			if row.Rule == string(health.RuleAPNotRunning) && obj.DeviceKey != "" && obj.APKey != "" {
				a.printf(msgInspectRiskPeer, i+1, a.nextCommand("inspect", "ap", "peers", "--collection-id", p.Scope.CollectionID, "--device-key", obj.DeviceKey, "--ap-key", obj.APKey))
				break
			}
		}
		return nil
	default:
		return a.renderChecks(v, doc["result"])
	}
}

func collectionArgs(scope inspect.Scope) []string {
	args := savedDevice([]string{"inspect", "collection", "resolve", "--operation", scope.Operation}, scope)
	if scope.Rule != "" {
		args = append(args, "--rule", scope.Rule)
	}
	return args
}

func (a *app) renderCollections(v inspectionView, p inspect.Page[inspect.CollectionChoice]) error {
	a.printf(msgSavedScope, p.Scope.Environment, p.Scope.Devices, p.Offset, p.Limit)
	a.batchGaps(p.Gaps)
	if slices.Contains(p.Gaps, "roaming_history_required") {
		a.roamingHint(p.Scope)
		return nil
	}
	if p.Total == 0 {
		a.printf(msgBatchNone)
		a.batchHint(p.Scope.DeviceKey)
		return nil
	}
	args := collectionArgs(p.Scope)
	if len(p.Rows) == 0 {
		savedPage(a, args, p)
		return nil
	}
	t := newTable(headCollectionChoices...)
	for _, c := range p.Rows {
		t.add(c.CollectionID, batchTime(c), strconv.Itoa(c.CompleteDevices), observedBool(&c.Recommended), batchOrigin(c))
	}
	if err := t.render(a.env.Stdout); err != nil {
		return err
	}
	if p.NextOffset > 0 {
		savedPage(a, args, p)
	}
	return nil
}

func (a *app) renderAPPeers(v inspectionView, p inspect.Page[inspect.APPeer]) error {
	t := newTable(headAPPeers...)
	for _, r := range p.Rows {
		peer, peerAP := "-", "-"
		if r.Peer != nil {
			peer, peerAP = a.inspectionKey(r.Peer.DeviceKey), a.inspectionKey(r.Peer.APKey)
		}
		t.add(a.inspectionKey(r.Object.DeviceKey), a.inspectionKey(r.Object.APKey), r.State, r.TunnelRole, peerRelations[r.Relation], observedBool(&r.Included), peer, peerAP, dash(r.PeerState), dash(r.PeerTunnelRole))
	}
	return renderBatch(a, v, msgAPPeers, p, t)
}
