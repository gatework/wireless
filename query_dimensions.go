package wireless

import (
	"slices"

	"github.com/gatework/netops/v2/evidence"
)

// StationDimensions lists the independent association, authentication and
// policy tables needed to explain a station. It never implies a config pull.
func StationDimensions() []evidence.Dimension {
	return []evidence.Dimension{DimensionClients, DimensionDot1X, DimensionMAC, DimensionAccessPoints, DimensionConflicts, DimensionBlocked}
}

// APDimensions omits service bindings for a list query. A detail view joins
// the selected AP's radios with their BSSs and associated clients.
func APDimensions(detail bool) []evidence.Dimension {
	dims := []evidence.Dimension{DimensionAccessPoints, DimensionClients}
	if detail {
		dims = append(dims, DimensionBSS)
	}
	return dims
}

// RadioDimensions is shared by radio quality and roaming diagnostics.
func RadioDimensions() []evidence.Dimension {
	return []evidence.Dimension{DimensionAccessPoints, DimensionClients, DimensionConfiguration}
}

// ReplayDimensions adds explanatory evidence only to a current, offline
// query. Optional tables never change required coverage or trigger probes.
func ReplayDimensions(required []evidence.Dimension) []evidence.Dimension {
	if len(required) == 0 {
		return Dimensions()
	}
	out := slices.Clone(required)
	if slices.Contains(required, DimensionClients) && slices.Contains(required, DimensionDot1X) && slices.Contains(required, DimensionAccessPoints) && !slices.Contains(out, DimensionBSS) {
		out = append(out, DimensionBSS)
	}
	if !slices.Contains(out, DimensionConfiguration) && (slices.Contains(required, DimensionConflicts) || slices.Contains(required, DimensionDot1X) || slices.Contains(required, DimensionMAC)) {
		out = append(out, DimensionConfiguration)
	}
	return out
}
