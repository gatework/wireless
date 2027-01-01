package operator

import (
	"context"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/associations"
)

// AssociationRequest pins an offline lookup to a single collection and controller scope.
type AssociationRequest struct {
	Scope                         wireless.ClientScope
	DBPath, CollectionID, Subject string
	Selector                      device.Selector
}

// ReadAssociations never initiates a new collection or falls back to the latest one.
func ReadAssociations(ctx context.Context, req AssociationRequest) (wireless.AssociationReport, error) {
	r, err := associations.Read(ctx, req.DBPath, req.CollectionID, req.Subject, req.Selector)
	r.Scope = req.Scope
	return r, err
}

// StationAccount is a private lookup result without the supplied account.
type StationAccount = associations.AccountMatch

// ResolveStationAccount resolves an exact account in authorized historical
// client receipts. Subsequent diagnosis still checks all association claims.
func ResolveStationAccount(ctx context.Context, req AssociationRequest) (StationAccount, error) {
	return associations.ResolveAccount(ctx, req.DBPath, req.CollectionID, req.Subject, req.Selector, req.Scope)
}
