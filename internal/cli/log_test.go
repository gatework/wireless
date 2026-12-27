package cli

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/wireless/internal/workflow"
)

func TestCollectionLogKeepsOnlySafeFacts(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})).With("request_id", "outer")
	report := workflow.Collected{
		CollectionID: "batch-one",
		Summary:      batch.Summary{Requested: 2, Counts: map[batch.State]int{batch.StateSucceeded: 1, batch.StateFailed: 1}},
		Receipts:     []cache.Receipt{{Device: device.Device{ID: "private-name"}, Failure: failure.CodeTimeout}},
	}
	logCollection(t.Context(), logger, "lab", time.Now(), report, failure.Wrap(failure.CodeTimeout, "private-command", errors.New("private-message")))
	if strings.Contains(out.String(), "private") {
		t.Fatal(out.String())
	}
	for _, part := range []string{"timeout", "batch-one", "partial", "device_key", "outer"} {
		if !strings.Contains(out.String(), part) {
			t.Errorf("missing %s in %s", part, out.String())
		}
	}
}
