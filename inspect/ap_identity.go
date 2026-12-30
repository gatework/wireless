package inspect

import (
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/health"
)

type hardware struct {
	mac           wireless.MAC
	serial, model string
	ambiguous     bool
	inventory     *hardwareClaims
}

type hardwareClaims struct {
	serials map[string]int
	macs    map[wireless.MAC]int
}

// Repeated hardware identifiers on one controller cannot establish identity.
// Count each inventory separately so a legitimate standby registration on
// another controller does not disqualify the AP.
func (e *evaluation) recordHardware(device string, rows []wireless.AccessPoint) {
	claims := &hardwareClaims{
		serials: make(map[string]int, len(rows)),
		macs:    make(map[wireless.MAC]int, len(rows)),
	}
	for i := range rows {
		if serial := rows[i].HardwareSerial(); serial != "" {
			claims.serials[serial]++
		}
		if mac := rows[i].MAC; !mac.IsZero() {
			claims.macs[mac]++
		}
	}
	for i := range rows {
		ap := &rows[i]
		id := hardware{mac: ap.MAC, serial: ap.HardwareSerial(), model: ap.Model, inventory: claims}
		id.ambiguous = claims.serials[id.serial] > 1 || !id.mac.Unicast() || claims.macs[id.mac] > 1
		key := APKey(device, ap.Name)
		e.hardware[key] = id
		if e.names != nil {
			e.names[key] = ap.Name
		}
	}
}

// An identifier missing on this row can only be supplied by the other
// sweep if no other AP on this controller already claimed it.
func (x hardware) claimedElsewhere(y hardware) bool {
	return x.inventory != nil && (x.mac.IsZero() && x.inventory.macs[y.mac] > 0 ||
		x.serial == "" && x.inventory.serials[y.serial] > 0)
}

func (x hardware) discontinuity(y hardware) string {
	mac := !x.mac.IsZero() && !y.mac.IsZero()
	serial := x.serial != "" && y.serial != ""
	switch {
	case x.ambiguous || y.ambiguous:
		return "hardware_unverified"
	case mac && x.mac != y.mac || serial && x.serial != y.serial || x.model != "" && y.model != "" && x.model != y.model:
		return "hardware_changed"
	case !mac && !serial || x.claimedElsewhere(y) || y.claimedElsewhere(x):
		return "hardware_unverified"
	default:
		return ""
	}
}

// A saved AP subject prefers MAC and falls back to serial while Idle. Index
// only outcomes already verified against their own independent inventory.
func (e *evaluation) registrations() map[string]*assess.Observation {
	byAP := make(map[string]*assess.Observation)
	for i := range e.rows {
		row := &e.rows[i]
		if row.Rule != string(health.RuleAPNotRunning) {
			continue
		}
		key := object(row.DeviceKey, row.Subject).APKey
		if key == "" {
			continue
		}
		if _, seen := byAP[key]; seen || row.Status != "pass" && row.Status != "fail" || row.ObservationID == "" {
			byAP[key] = nil
			continue
		}
		byAP[key] = row
	}
	return byAP
}

// Reconcile the two temporary comparison inputs only. Preserve the failing
// subject so the transition still identifies the original finding. Compare
// remains responsible for the policy, clocks and all supporting evidence.
func alignRegistrations(a, b evaluation) {
	before := a.registrations()
	if len(before) == 0 {
		return
	}
	for key, right := range b.registrations() {
		left := before[key]
		if left == nil || right == nil || left.Subject == right.Subject {
			continue
		}
		x, y := a.hardware[key], b.hardware[key]
		if x.mac.IsZero() == y.mac.IsZero() || x.serial == "" || x.serial != y.serial || x.discontinuity(y) != "" {
			continue
		}
		if right.Status == "fail" {
			left.Subject = right.Subject
		} else {
			right.Subject = left.Subject
		}
	}
}
