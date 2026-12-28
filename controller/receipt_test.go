package controller_test

import (
	"testing"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/wireless/controller"
)

func TestReceiptFailure(t *testing.T) {
	t.Parallel()
	complete := cache.DimensionReceipt{Status: evidence.StatusComplete, Source: cache.SourceCollected}
	failed := cache.DimensionReceipt{Status: evidence.StatusFailed, Source: cache.SourceUnavailable}
	for _, tc := range []struct {
		name string
		r    cache.Receipt
		want failure.Code
	}{
		{"unavailable_identity", cache.Receipt{Identity: cache.IdentityUnavailable}, ""},
		{"skipped_placeholder", cache.Receipt{Failure: failure.CodeTimeout, Dimensions: []cache.DimensionReceipt{{Status: evidence.StatusNotRequested}}}, failure.CodeTimeout},
		{"command_timeout", cache.Receipt{Failure: failure.CodeTimeout, Dimensions: []cache.DimensionReceipt{complete, failed}}, ""},
		{"unexplained_timeout", cache.Receipt{Failure: failure.CodeTimeout, Dimensions: []cache.DimensionReceipt{complete}}, failure.CodeTimeout},
		{"controller_error", cache.Receipt{Failure: failure.CodeStorage, Dimensions: []cache.DimensionReceipt{complete, failed}}, failure.CodeStorage},
		{"receipt_mismatch", cache.Receipt{Identity: cache.IdentityMismatch}, failure.CodeDrifted},
		{"dimension_mismatch", cache.Receipt{Failure: failure.CodeTimeout, Dimensions: []cache.DimensionReceipt{failed, {Identity: cache.IdentityMismatch}}}, failure.CodeDrifted},
		{"command_mismatch", cache.Receipt{Dimensions: []cache.DimensionReceipt{{Commands: []cache.CommandReceipt{{Identity: cache.IdentityMismatch}}}}}, failure.CodeDrifted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := controller.ReceiptFailure(tc.r); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
