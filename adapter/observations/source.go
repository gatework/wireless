package observations

import (
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

// Source returns the unique witness of a freshly collected single-command
// table. A partial, ambiguous or inherited receipt is not a new observation.
func Source(m *environment.Member, collection string, table evidence.Dimension) string {
	if m.Receipt.Identity == cache.IdentityMismatch {
		return ""
	}
	var ref string
	for _, dim := range m.Receipt.Dimensions {
		if dim.Dimension != table {
			continue
		}
		if dim.Identity == cache.IdentityMismatch || ref != "" || !dim.Status.Complete() || dim.Source != cache.SourceCollected || dim.ObservedAt.IsZero() || len(dim.Commands) != 1 {
			return ""
		}
		cmd := dim.Commands[0]
		if cmd.Identity == cache.IdentityMismatch || !dim.MatchesCommand(cmd.Command) || cmd.Failure != "" || cmd.ObservedAt.After(time.Now()) {
			return ""
		}
		count := 0
		for _, o := range m.Capture.Outputs {
			if o.Command == cmd.Command {
				if o.Identity == cache.IdentityMismatch {
					return ""
				}
				count++
			}
		}
		if count != 1 {
			return ""
		}
		ob := m.Observations(collection, []string{cmd.Command})
		if len(ob.Evidence) != 1 || !ob.ObservedAt.Equal(dim.ObservedAt) {
			return ""
		}
		ref = m.SourceObservation(collection, []evidence.SourceRef{{Command: cmd.Command, Digest: cmd.Digest}})
		if ref != ob.Evidence[0] {
			return ""
		}
	}
	return ref
}
