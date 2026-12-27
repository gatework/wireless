package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/internal/workflow"
)

// CollectionExport owns one private run directory, separate from the rolling cache.
type CollectionExport struct {
	batch       *store.Store
	environment string
	started     time.Time
	now         func() time.Time
}

// NewCollectionExport reserves an exclusive directory even for simultaneous runs.
func NewCollectionExport(root, environment string, now func() time.Time) (*CollectionExport, error) {
	started := now().UTC()
	batch, err := store.NewBatch(root, started)
	if err != nil {
		return nil, err
	}
	return &CollectionExport{batch: batch, environment: environment, started: started, now: now}, nil
}

// Write persists only the command bodies attested by this device's terminal receipt.
func (e *CollectionExport) Write(ctx context.Context, c capture.Capture, r cache.Receipt) error {
	// Importing the exported snapshot cannot restore a controller-wide
	// identity failure from the separate collection manifest.
	if !c.Empty() && (controller.ReceiptFailure(r) == failure.CodeDrifted ||
		c.Host != r.Device.Mgmt || c.DeviceKey != "" && c.DeviceKey != r.DeviceKey()) {
		return errors.New("wireless: collection export device identity mismatch")
	}
	selected := capture.Capture{Host: r.Device.Mgmt, DeviceKey: r.DeviceKey(), Prompt: c.Prompt}
	verified := make(map[string]cache.CommandReceipt)
	now := e.now()
	for _, dim := range r.Dimensions {
		for _, cr := range dim.Commands {
			if cr.Source == cache.SourceUnavailable {
				continue
			}
			if old, ok := verified[cr.Command]; ok && old == cr {
				continue
			}
			o, ok := c.Output(cr.Command)
			if !ok || !matchesObservation(cr, o, e.started, now) {
				return fmt.Errorf("wireless: collection export command receipt mismatch for %s", r.Device.ID)
			}
			if _, ok := verified[cr.Command]; !ok {
				selected.Outputs = append(selected.Outputs, o)
			}
			verified[cr.Command] = cr
		}
	}
	if selected.Empty() {
		return nil
	}
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	return snapshot.WriteExport(persist, filepath.Join(e.batch.Root(), selected.Host.String()), e.environment, r.Device, selected)
}

func matchesObservation(r cache.CommandReceipt, o capture.Output, start, now time.Time) bool {
	if r.Identity != o.Identity || r.CollectionID != o.CollectionID || r.Failure != o.Failure || !r.ObservedAt.Equal(o.RecordedAt) || r.ObservedAt.After(now) || o.OK() && r.ObservedAt.IsZero() {
		return false
	}
	if r.Source != cache.SourceReused && (r.Source != cache.SourceCollected || !r.ObservedAt.IsZero() && r.ObservedAt.Before(start)) {
		return false
	}
	return o.Digest() == r.Digest
}

// Finish publishes the terminal outcomes, including controllers without responses.
func (e *CollectionExport) Finish(ctx context.Context, result workflow.Collected) (string, error) {
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_, err := e.batch.WriteJSON(persist, "collection.json", struct {
		workflow.Collected
		Started  time.Time `json:"started_at"`
		Finished time.Time `json:"finished_at"`
	}{result, e.started, e.now().UTC()})
	if err != nil {
		return "", err
	}
	return e.batch.Root(), nil
}

// Discard removes this run's incomplete export when persistence fails.
func (e *CollectionExport) Discard() error { return os.RemoveAll(e.batch.Root()) }
