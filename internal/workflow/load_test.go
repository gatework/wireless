package workflow_test

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/netops/v2/capture"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

type cancelDecoder struct {
	*h3c.Vendor

	cancel      context.CancelFunc
	calls       int
	observedErr error
}

func (v *cancelDecoder) DecodeContext(ctx context.Context, c capture.Capture) (*wireless.Snapshot, error) {
	v.calls++
	s, err := v.Vendor.DecodeContext(ctx, c)
	v.cancel()
	v.observedErr = ctx.Err()
	// Simulate cancellation after the vendor has finished its last check.
	return s, err
}

func TestDecodeCancellation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		captures, calls int
	}{
		{"empty", 0, 0},
		{"last decoder", 1, 1},
		{"queued captures", 10, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.captures == 0 {
				cancel()
			}
			v := &cancelDecoder{Vendor: h3c.New(h3c.Options{}), cancel: cancel}
			ix, err := workflow.Decode(ctx, v, make([]capture.Capture, tc.captures), 1)
			if !errors.Is(err, context.Canceled) || ix != nil || v.calls != tc.calls {
				t.Fatalf("index present = %v, err = %v, calls = %d", ix != nil, err, v.calls)
			}
			if v.calls > 0 && !errors.Is(v.observedErr, context.Canceled) {
				t.Fatalf("decoder did not observe caller cancellation: %v", v.observedErr)
			}
		})
	}
}

func TestDecodePreservesCaptureOrder(t *testing.T) {
	t.Parallel()
	captures := []capture.Capture{{Prompt: "<first>"}, {Prompt: "<second>"}}
	ix, err := workflow.Decode(t.Context(), h3c.New(h3c.Options{}), captures, 2)
	if err != nil {
		t.Fatal(err)
	}
	got := ix.Snapshots()
	if len(got) != 2 || got[0].Controller.Name != "first" || got[1].Controller.Name != "second" {
		t.Fatalf("unexpected capture order: %v", got)
	}
}
