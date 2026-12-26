package cli

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
)

func TestRoundGate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		gate := make(roundGate, 1)
		release := make(chan struct{})
		go func() {
			if _, err := gate.run(t.Context(), func() (string, error) { <-release; return "", nil }); err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		call := func() (string, error) { t.Error("overlapping or cancelled round"); return "", nil }
		go func() {
			if _, err := gate.run(ctx, call); !errors.Is(err, context.Canceled) {
				t.Errorf("queued task = %v", err)
			}
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		close(release)
		synctest.Wait()
		if _, err := gate.run(ctx, call); !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
		if result, err := gate.run(t.Context(), func() (string, error) { return "ok", nil }); err != nil || result != "ok" {
			t.Fatal(result, err)
		}
	})
}
