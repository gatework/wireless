package controller

import (
	"slices"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/wireless"
)

// ReceiptFailure returns the failure that applies to every table in an
// acquisition. A command-local failure must have an affected table to explain
// it. Callers still verify the source and completeness of each requested table.
func ReceiptFailure(r cache.Receipt) failure.Code {
	if r.IdentityConflict() {
		return failure.CodeDrifted
	}
	var incomplete bool
	for _, dim := range r.Dimensions {
		if dim.Status != evidence.StatusNotRequested && (!dim.Status.Complete() || dim.HasFallback() || dim.Source == cache.SourceUnavailable) {
			incomplete = true
		}
	}
	local := []failure.Code{failure.CodeIncomplete, failure.CodeTimeout, failure.CodeRejected, failure.CodeUnsupported, failure.CodeLimit}
	if incomplete && slices.Contains(local, r.Failure) {
		return ""
	}
	return r.Failure
}

// ReplayableConfiguration permits a decoder to revisit a partial receipt
// for declaration discovery. It never attests a command or upgrades coverage.
// Callers must still verify the raw output and its observation time.
func ReplayableConfiguration(r cache.Receipt, dim cache.DimensionReceipt) bool {
	return dim.Dimension == wireless.DimensionConfiguration && dim.Status == evidence.StatusPartial &&
		dim.Source == cache.SourceCollected && !dim.HasFallback() && !r.IdentityConflict() &&
		r.StorageFailure == "" && r.CloseFailure == "" && (r.Failure == "" || r.Failure == failure.CodeIncomplete)
}
