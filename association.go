package wireless

import (
	"net/netip"
	"time"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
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
}

// AssociationCandidate is one recorded association. Public exports carry the AP claim.
// Stations carry the additional evidence available from a private capture.
type AssociationCandidate struct {
	DeviceKey     string              `json:"device_key"`
	ObservationID string              `json:"observation_id,omitempty"`
	AP            string              `json:"ap"`
	ObservedAt    time.Time           `json:"observed_at"`
	Stations      []AssociatedStation `json:"stations,omitempty"`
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
	SessionGap string        `json:"-"`
	Sessions   []AuthSession `json:"sessions,omitempty"`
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
