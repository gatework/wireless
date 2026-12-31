package wireless

import (
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

// AssociationReport includes all selected controllers, even those that failed to observe clients.
type AssociationReport struct {
	CollectionID string                  `json:"collection_id"`
	Subject      string                  `json:"subject"`
	Controllers  []AssociationController `json:"controllers"`
	Candidates   []AssociationCandidate  `json:"candidates"`
}

// AssociationController describes the selected inventory identity and its client coverage.
type AssociationController struct {
	Device         device.Device   `json:"device"`
	DeviceKey      string          `json:"device_key"`
	Status         evidence.Status `json:"status"`
	Failure        string          `json:"failure,omitempty"`
	InventoryBasis string          `json:"inventory_basis"`
	ObservedAt     time.Time       `json:"observed_at,omitzero"`
	ClientGap      string          `json:"client_gap,omitempty"`
}

// ClientScopeComplete reports whether every selected controller supplied
// fresh client evidence within one comparison window. A public claim alone
// cannot establish the absence of competing associations.
func (r *AssociationReport) ClientScopeComplete() bool {
	var first, last time.Time
	for _, c := range r.Controllers {
		if !c.Status.Complete() || c.ClientGap != "" || c.ObservedAt.IsZero() {
			return false
		}
		if first.IsZero() || c.ObservedAt.Before(first) {
			first = c.ObservedAt
		}
		if c.ObservedAt.After(last) {
			last = c.ObservedAt
		}
	}
	return SessionTimeVerified(first, last)
}

// AssociationCandidate is one recorded association. Public exports carry the AP claim.
// Stations carry the additional evidence available from a private capture.
type AssociationCandidate struct {
	// Attachment is separately witnessed, never inferred from an AP name.
	Attachment    AssociationAttachment `json:"-"`
	DeviceKey     string                `json:"device_key"`
	ObservationID string                `json:"observation_id,omitempty"`
	AP            string                `json:"ap"`
	ObservedAt    time.Time             `json:"observed_at"`
	Stations      []AssociatedStation   `json:"stations,omitempty"`
}

// ForwardingLocation is the controller's explicit per-client traffic disposition.
type ForwardingLocation string

// Explicit station forwarding locations. The zero value is unknown.
const (
	ForwardAtAP         ForwardingLocation = "ap"
	ForwardAtController ForwardingLocation = "controller"
)

// AssociationAttachment holds private AP identity and client forwarding evidence.
// The AP and client observation clocks are independent.
type AssociationAttachment struct {
	MAC           MAC
	ObservedAt    time.Time
	ObservationID string
	Forwarding    ForwardingLocation
	Gap           string
}

// AssociatedStation links client and authentication evidence by exact MAC on the same AC.
// The collection supplies no routing-instance identity.
type AssociatedStation struct {
	MAC  MAC        `json:"mac"`
	IPv4 netip.Addr `json:"ipv4,omitzero"`
	IPv6 netip.Addr `json:"ipv6,omitzero"`
	SSID string     `json:"ssid,omitempty"`
	VLAN int        `json:"vlan,omitempty"`
	// Sessions contains at most one fresh, uniquely matching authorization.
	SessionGap string        `json:"session_gap,omitempty"`
	Sessions   []AuthSession `json:"sessions,omitempty"`
}

// AddressState preserves the distinction between an explicit absence and
// missing or damaged input, even though all three carry a zero netip.Addr.
type AddressState string

// States for an address field reported by a controller.
const (
	AddressPresent AddressState = "present"
	AddressAbsent  AddressState = "absent"
	AddressUnknown AddressState = "unknown"
	AddressScoped  AddressState = "scoped"
	AddressInvalid AddressState = "invalid"
)

// IPv4Status validates the family as well as the parser's field state.
// For caller-constructed records a zero address defaults to absent.
func (c *Client) IPv4Status() AddressState {
	if c.IPv4State == AddressInvalid || c.IPv4State == AddressUnknown {
		return c.IPv4State
	}
	if !c.IPv4.IsValid() || c.IPv4.Is4() && c.IPv4.IsUnspecified() {
		if c.IPv4State == AddressPresent {
			return AddressInvalid
		}
		return AddressAbsent
	}
	if !AssociationAddress(c.IPv4, 32).IsValid() || c.IPv4State == AddressAbsent {
		return AddressInvalid
	}
	return AddressPresent
}

// AssociationAddress returns a usable endpoint address of the expected family.
// A zone is controller-local device text and must not become an export or join key.
func AssociationAddress(addr netip.Addr, bits int) netip.Addr {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" || addr.BitLen() != bits || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.Addr{}
	}
	return addr
}
