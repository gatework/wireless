package operator

import (
	"strings"

	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
)

// Bind only the table belonging to the controller that actually reported
// the client. A second controller's same-named AP cannot fill this gap.
func stationAttachment(m *environment.Member, id string, snap *wireless.Snapshot, client *wireless.Client) wireless.AssociationAttachment {
	result := wireless.AssociationAttachment{Forwarding: client.Forwarding, Gap: "ap_identity_unverified"}
	table := &snap.AccessPoints
	if !table.Status.Complete() || len(table.Issues) != 0 || table.ObservedAt.IsZero() || client.APName == "" {
		return result
	}
	proof := observations.Source(m, id, wireless.DimensionAccessPoints)
	if proof == "" || m.SourceObservation(id, table.Sources) != proof {
		return result
	}
	ap, ok := snap.AccessPoint(client.APName)
	if !ok || !ap.Running() || ap.TunnelRole == wireless.TunnelBackup || ap.MAC.IsZero() || !ap.MAC.Unicast() {
		return result
	}
	if client.APID != 0 && ap.ID != client.APID || client.MAC == ap.MAC {
		result.Gap = "ap_identity_conflict"
		return result
	}
	serial := ap.HardwareSerial()
	for i := range table.Facts {
		other := &table.Facts[i]
		if other != ap && (strings.EqualFold(other.Name, ap.Name) || ap.ID > 0 && ap.ID == other.ID ||
			ap.MAC == other.MAC || serial != "" && serial == other.HardwareSerial()) {
			result.Gap = "ap_identity_conflict"
			return result
		}
	}
	result.MAC, result.ObservedAt, result.ObservationID, result.Gap = ap.MAC, table.ObservedAt, proof, ""
	return result
}
