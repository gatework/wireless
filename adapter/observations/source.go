package observations

import (
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless/controller"
)

// Source returns the unique witness of a freshly collected single-command
// table. A partial, ambiguous or inherited receipt is not a new observation.
func Source(m *environment.Member, collection string, table evidence.Dimension) string {
	return source(m, collection, table, evidence.StatusComplete)
}

// PartialSource identifies a verified command whose decoded table is incomplete.
// It may document a skipped rule but cannot support an assessment or recovery.
func PartialSource(m *environment.Member, collection string, table evidence.Dimension) string {
	return source(m, collection, table, evidence.StatusPartial)
}

func source(m *environment.Member, collection string, table evidence.Dimension, status evidence.Status) string {
	if m == nil || collection == "" {
		return ""
	}
	if !m.Device.Mgmt.IsValid() || m.Capture.Host.Unmap() != m.Device.Mgmt.Unmap() ||
		m.Capture.DeviceKey != "" && m.Capture.DeviceKey != m.Receipt.DeviceKey() {
		return ""
	}
	dim, ok := collectedTable(m.Receipt, table, status)
	if !ok {
		return ""
	}
	cmd := dim.Commands[0]
	if !uniqueCommand(m, cmd) {
		return ""
	}
	ob := m.Observations(collection, []string{cmd.Command})
	if len(ob.Evidence) != 1 || !ob.ObservedAt.Equal(dim.ObservedAt) {
		return ""
	}
	ref := m.SourceObservation(collection, []evidence.SourceRef{{Command: cmd.Command, Digest: cmd.Digest}})
	if ref != ob.Evidence[0] {
		return ""
	}
	return ref
}

// CollectedTable checks the header of a single-command observation. Reading
// facts still requires Source to bind the command body to the same receipt.
func CollectedTable(r cache.Receipt, table evidence.Dimension) (cache.DimensionReceipt, bool) {
	return collectedTable(r, table, evidence.StatusComplete)
}

func collectedTable(r cache.Receipt, table evidence.Dimension, status evidence.Status) (cache.DimensionReceipt, bool) {
	var found cache.DimensionReceipt
	if controller.ReceiptFailure(r) != "" {
		return found, false
	}
	for _, dim := range r.Dimensions {
		if dim.Dimension != table {
			continue
		}
		if found.Dimension != "" || dim.Status != status || dim.Source != cache.SourceCollected || len(dim.Commands) != 1 {
			return cache.DimensionReceipt{}, false
		}
		cmd := dim.Commands[0]
		if !dim.MatchesCommand(cmd.Command) || cmd.Failure != "" || cmd.ObservedAt.After(time.Now()) {
			return cache.DimensionReceipt{}, false
		}
		found = dim
	}
	return found, found.Dimension != ""
}

func uniqueCommand(m *environment.Member, cmd cache.CommandReceipt) bool {
	found := false
	for _, o := range m.Capture.Outputs {
		if o.Command != cmd.Command {
			continue
		}
		if found || o.Identity != cmd.Identity || o.CollectionID != cmd.CollectionID {
			return false
		}
		found = true
	}
	return found
}

// DecodedSource additionally binds a complete decoded table to the same
// command as its receipt. Comparing metadata before Source avoids hashing a
// potentially large controller reply twice.
func DecodedSource[T any](m *environment.Member, collection string, table evidence.Observation[T]) string {
	if m == nil || !table.Status.Complete() || len(table.Sources) != 1 {
		return ""
	}
	src := table.Sources[0]
	for _, dim := range m.Receipt.Dimensions {
		if dim.Dimension != table.Dimension {
			continue
		}
		if !dim.MatchesCommand(src.Command) || dim.Commands[0].Digest != src.Digest || !dim.ObservedAt.Equal(table.ObservedAt) {
			return ""
		}
		return Source(m, collection, dim.Dimension)
	}
	return ""
}
