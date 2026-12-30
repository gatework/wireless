package inspect

import (
	"net/netip"
	"regexp"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/wireless/health"
)

var reference = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,159}$")

// ValidateQuery checks an operation name (without the wireless prefix) and
// its filters before any inventory or collection lookup. Zero Limit means
// the default page size for Go callers.
func ValidateQuery(name string, q Query) error {
	if q.Limit < 0 || q.Limit > 100 || q.Offset < 0 || q.Offset > 2147483647 || q.RadioID < 0 || q.RadioID > 2147483647 {
		return ErrQuery
	}
	for _, s := range []string{q.DeviceKey, q.APKey, q.CollectionID, q.Before, q.After} {
		if s != "" && !reference.MatchString(s) {
			return ErrQuery
		}
	}
	if q.APID < 0 || q.APID > 2147483647 {
		return ErrQuery
	}
	for _, ip := range []string{q.APIP, q.MgmtIP} {
		if ip != "" {
			if _, ok := InventoryAddress(ip); !ok {
				return ErrQuery
			}
		}
	}
	if q.Target != "" {
		if _, err := ExactTarget(q.Target, name == "auth.sessions" || name == "service.check"); err != nil || len(q.Target) > 64 {
			return ErrQuery
		}
	}
	if q.Rule != "" {
		rules, err := catalog()
		if err != nil {
			return err
		}
		if _, ok := rules[assess.RuleID(q.Rule)]; !ok {
			return ErrQuery
		}
	}
	if q.Severity != "" {
		level, err := assess.ParseSeverity(q.Severity)
		if err != nil || level.String() != q.Severity {
			return ErrQuery
		}
	}
	return allowedFilters(name, q)
}

// Construct the accepted subset explicitly. Unused filters must never be
// echoed in Scope as though the data had actually been filtered.
func allowedFilters(name string, q Query) error {
	accepted := Query{Offset: q.Offset, Limit: q.Limit, DeviceKey: q.DeviceKey}
	switch name {
	case "controller.list":
		accepted.MgmtIP = q.MgmtIP
	case "assessment.list", "coverage":
	case "redundancy":
		accepted.DeviceKey, accepted.CollectionID = "", q.CollectionID
	case "collection.resolve":
		if len(PrimaryDimensions(q.Operation, q.Rule)) == 0 {
			return ErrQuery
		}
		accepted.Operation, accepted.Rule = q.Operation, q.Rule
	case "risk.compare":
		if q.Before == "" || q.After == "" || q.Before == q.After {
			return ErrQuery
		}
		accepted.Before, accepted.After, accepted.Rule = q.Before, q.After, q.Rule
	default:
		if q.CollectionID == "" {
			return ErrQuery
		}
		accepted.CollectionID = q.CollectionID
		if err := collectionFilters(name, q, &accepted); err != nil {
			return err
		}
	}
	if accepted != q {
		return ErrQuery
	}
	return nil
}

func collectionFilters(name string, q Query, accepted *Query) error {
	switch name {
	case "controller.get", "config.aps", "config.services":
		if q.DeviceKey == "" {
			return ErrQuery
		}
	case "ap.list":
		accepted.APID, accepted.APIP, accepted.InventoryOnly = q.APID, q.APIP, q.InventoryOnly
	case "ap.check":
		if q.DeviceKey == "" {
			return ErrQuery
		}
		accepted.APKey = q.APKey
	case "radio.check":
		if q.DeviceKey == "" || q.APKey == "" {
			return ErrQuery
		}
		accepted.APKey, accepted.RadioID = q.APKey, q.RadioID
	case "service.check":
		if q.DeviceKey == "" || q.Target == "" {
			return ErrQuery
		}
		accepted.Target = q.Target
	case "ap.get", "ap.peers":
		if q.APKey == "" || q.DeviceKey == "" {
			return ErrQuery
		}
		accepted.APKey = q.APKey
	case "client.list":
		accepted.Target, accepted.Weak = q.Target, q.Weak
		accepted.APKey, accepted.RadioID = q.APKey, q.RadioID
	case "radio.list", "bss.list":
		accepted.APKey, accepted.RadioID = q.APKey, q.RadioID
	case "client.associations", "client.diagnose", "auth.sessions":
		if name != "auth.sessions" && q.Target == "" {
			return ErrQuery
		}
		accepted.Target = q.Target
	case "risk.list", "risk.summary":
		if q.Confirmation != "" && q.Confirmation != ConfirmationObserved && q.Confirmation != ConfirmationNeedsVerification {
			return ErrQuery
		}
		accepted.Confirmation = q.Confirmation
		if q.APKey != "" && q.Rule != "" && !health.AppliesToAP(assess.RuleID(q.Rule)) {
			return ErrQuery
		}
		accepted.APKey, accepted.Rule, accepted.Severity = q.APKey, q.Rule, q.Severity
	default:
		return ErrQuery
	}
	return nil
}

// InventoryAddress parses one controller or AP address for exact matching.
func InventoryAddress(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	return addr, !addr.IsUnspecified() && !addr.IsMulticast() && addr != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}
