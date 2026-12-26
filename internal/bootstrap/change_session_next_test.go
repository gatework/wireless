//go:build netops_next

package bootstrap

import (
	"context"
	"testing"

	"github.com/gatework/netops/ops"
)

func TestStationOptionalCapabilities(t *testing.T) {
	t.Parallel()
	// Exercise capability discovery without invoking a transport.
	type readOnly struct{ ops.Session }
	type writable struct {
		readOnly
		ops.Writer
	}
	type supported struct {
		writable
		ops.Saver
		ops.ConfigCapturer
		ops.Checkpointer
	}
	allow := func(context.Context) error { return nil }
	for _, tc := range []struct {
		session ops.Session
		write   bool
		extras  bool
	}{
		{readOnly{}, false, false},
		{writable{}, true, false},
		{supported{}, true, true},
	} {
		session := guardStation(tc.session, allow)
		_, write := session.(ops.Writer)
		_, save := session.(ops.Saver)
		_, config := session.(ops.ConfigCapturer)
		_, checkpoint := session.(ops.Checkpointer)
		if write != tc.write || save != tc.extras || config != tc.extras || checkpoint != tc.extras {
			t.Fatalf("%T acquired or lost a capability: writer=%t saver=%t config=%t checkpoint=%t",
				tc.session, write, save, config, checkpoint)
		}
	}
}
