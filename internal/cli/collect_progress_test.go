package cli

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/term"
)

func TestCollectCancellationSummary(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var stderr bytes.Buffer
	p := term.NewBatchProgress(ctx, &stderr, true)
	p.Begin(phaseCollect, 4)
	events := captureEvents(p)
	first := netip.MustParseAddr("192.0.2.1")
	done := device.Device{Mgmt: first}
	failed := device.Device{Mgmt: first.Next()}
	active := device.Device{Mgmt: first.Next().Next()}
	events.Started(done)
	events.Finished(batch.Result[capture.Capture]{Device: done, State: batch.StateSucceeded})
	events.Started(failed)
	events.Finished(batch.Result[capture.Capture]{Device: failed, State: batch.StateFailed})
	events.Started(active)
	cancel()
	events.Finished(batch.Result[capture.Capture]{Device: active, State: batch.StateFailed})
	p.Close()
	if !strings.Contains(stderr.String(), "采集快照已取消：已成功 1 台，未成功完成 3 台（执行中 1，未开始 1，此前失败 1）") {
		t.Fatalf("unexpected cancellation summary: %q", stderr.String())
	}
}
