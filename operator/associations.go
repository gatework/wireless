package operator

import (
	"context"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/associations"
)

// AssociationRequest pins an offline lookup to a single collection and controller scope.
type AssociationRequest struct {
	DBPath, CollectionID, Subject string
	Selector                      device.Selector
}

// ReadAssociations never initiates a new collection or falls back to the latest one.
func ReadAssociations(ctx context.Context, req AssociationRequest) (wireless.AssociationReport, error) {
	return associations.Read(ctx, req.DBPath, req.CollectionID, req.Subject, req.Selector)
}
