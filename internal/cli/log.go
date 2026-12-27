package cli

import (
	"context"
	"log/slog"
	"time"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/wireless/internal/workflow"
)

// Use generated identifiers and closed issue codes. Device labels, queries,
// command output and wrapped error text are intentionally absent.
func logCollection(ctx context.Context, logger *slog.Logger, environment string, start time.Time, res workflow.Collected, err error) {
	if !logger.Enabled(ctx, slog.LevelWarn) {
		return
	}
	level, status := slog.LevelInfo, "ok"
	succeeded := res.Summary.Counts[batch.StateSucceeded]
	if succeeded == 0 {
		level, status = slog.LevelWarn, "failed"
	} else if err != nil || succeeded < res.Summary.Requested {
		level, status = slog.LevelWarn, "partial"
	}
	log := logger.With("module", "wireless", "operation", "wireless.collect", "environment", environment, "collection_id", res.CollectionID)
	for _, receipt := range res.Receipts {
		broken := receipt.Failure != "" || receipt.StorageFailure != "" || receipt.CloseFailure != ""
		if broken {
			level = slog.LevelWarn
			if status == "ok" {
				status = "partial"
			}
		}
		log.DebugContext(ctx, "collection", "stage", "receipt", "device_key", receipt.DeviceKey(), "source", receipt.Source, "code", receipt.Failure, "close_failure", receipt.CloseFailure, "storage_failure", receipt.StorageFailure)
	}
	log.Log(ctx, level, "collection", "stage", "collected", "status", status, "duration_ms", time.Since(start).Milliseconds(), "devices", len(res.Receipts), "codes", failure.Classify(err))
}
