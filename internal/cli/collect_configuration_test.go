package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gatework/netops/v2/batch"
	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/vendors/h3c"
)

type simulatedConfig struct{ d device.Device }

func (simulatedConfig) Identity() cache.IdentityStatus { return cache.IdentityMatched }

func (s simulatedConfig) Collect(_ context.Context, cmds []string, _ *budget.Budget) (capture.Capture, error) {
	if !slices.Equal(cmds, []string{h3c.CommandConfiguration}) {
		return capture.Capture{}, failure.New(failure.CodeRejected, "unexpected command")
	}
	return capture.Capture{Host: s.d.Mgmt, Outputs: []capture.Output{{
		Command: cmds[0], Raw: "#\n sysname lab\n#\nreturn\n", RecordedAt: time.Now().UTC(),
	}}}, nil
}

type simulatedDial struct {
	mu    sync.Mutex
	calls map[string]int
	first func(context.Context, device.Device, func(context.Context, ops.Session) error) (error, error)
}

func (*simulatedDial) CheckCredentials(context.Context, device.Device) error { return nil }
func (d *simulatedDial) Open(ctx context.Context, target device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	d.mu.Lock()
	d.calls[target.ID]++
	n := d.calls[target.ID]
	d.mu.Unlock()
	if n == 1 {
		return d.first(ctx, target, fn)
	}
	return fn(ctx, simulatedConfig{target}), nil
}

func TestConfigurationRetryFleet(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	a := app{env: Env{Home: root, Now: time.Now, Stdout: io.Discard, Stderr: io.Discard}}
	cfg := &bootstrap.Config{CacheDir: filepath.Join(root, "cache")}
	plan := collectPreview{Plan: workflow.CollectionPlan{Requested: []evidence.Dimension{wireless.DimensionConfiguration}, Parallel: 50, Scope: "controller", MaxAge: "0s"}}
	for i := 1; i <= 50; i++ {
		plan.Targets = append(plan.Targets, device.Device{ID: fmt.Sprintf("ac%d", i), Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), Platform: h3c.Platform}.Normalize())
	}
	d := &simulatedDial{calls: map[string]int{}, first: func(ctx context.Context, target device.Device, fn func(context.Context, ops.Session) error) (error, error) {
		if i := target.Mgmt.As4()[3]; i <= 6 {
			code := []failure.Code{failure.CodeUnreachable, failure.CodeClosed, failure.CodeTimeout}[i%3]
			return failure.New(code, "connect"), nil
		}
		return fn(ctx, simulatedConfig{target}), nil
	}}
	result, err := collectConfiguration(ctx, plan, d, func(p collectPreview, port ops.Dialer) (workflow.Collected, error) {
		return a.executeCollection(ctx, cfg, p, workflow.CollectRequest{Dialer: port}, true, "")
	})
	if err != nil || result.Retry == nil || result.EffectiveSummary == nil {
		t.Fatalf("retry=%v counts=%v code=%v err=%v", result.Retry != nil, result.Summary.Counts, failure.Classify(err), err)
	}
	retry := result.Retry
	if result.Summary.Counts[batch.StateFailed] != 6 || retry.Summary.Counts[batch.StateSucceeded] != 6 || retry.Plan.Parallel != 6 || result.EffectiveSummary.Counts[batch.StateSucceeded] != 50 || retry.CollectionID == result.CollectionID {
		t.Fatalf("first=%v retry=%v effective=%v", result.Summary.Counts, retry.Summary.Counts, result.EffectiveSummary.Counts)
	}
	for i, target := range plan.Targets {
		want := 1
		if i < 6 {
			want++
		}
		if d.calls[target.ID] != want {
			t.Fatalf("device %d had %d calls", i, d.calls[target.ID])
		}
	}
	layout := nbootstrap.Env{App: "wireless", Home: root}
	path, err := environment.Path(layout.DatabaseTarget(layout.EnvironmentName(nil)), layout.EnvironmentName(nil))
	if err != nil {
		t.Fatal(err)
	}
	var attempts, success, failures int
	err = environment.Read(ctx, path, func(db *sql.DB) error {
		return db.QueryRowContext(ctx, "SELECT count(*),sum(decode_status='complete'),sum(decode_status='failed' AND object_count=0) FROM wireless_config_evidence").Scan(&attempts, &success, &failures)
	})
	if err != nil || attempts != 56 || success != 50 || failures != 6 {
		t.Fatal(attempts, success, failures, err)
	}
}

func TestConfigurationConnectionStage(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	target := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.3"), Platform: h3c.Platform}
	for _, tc := range []struct {
		code                        failure.Code
		entered, closeFailure, want bool
	}{
		{failure.CodeTimeout, true, false, false}, {failure.CodeTimeout, false, false, true},
		{failure.CodeClosed, false, true, false}, {failure.CodeClosed, true, false, true},
		{failure.CodeAuth, false, false, false}, {failure.CodeLocked, false, false, false},
		{failure.CodeHostKey, false, false, false}, {failure.CodeDrifted, false, false, false},
		{failure.CodeIncomplete, true, false, false}, {failure.CodeStorage, false, false, false},
		{failure.CodeRejected, true, false, false}, {failure.CodeCancelled, false, false, false},
	} {
		port := &configurationDialer{Dialer: &simulatedDial{calls: map[string]int{}, first: func(ctx context.Context, target device.Device, fn func(context.Context, ops.Session) error) (error, error) {
			if tc.entered {
				_ = fn(ctx, simulatedConfig{target})
			}
			var closeErr error
			if tc.closeFailure {
				closeErr = failure.New(failure.CodeClosed, "close")
			}
			return failure.New(tc.code, "connect"), closeErr
		}}}
		_, _ = port.Open(ctx, target, func(context.Context, ops.Session) error { return nil })
		if _, ok := port.retryable.Load(cache.DeviceKey(target, "")); ok != tc.want {
			t.Errorf("%v retry=%t", tc, ok)
		}
	}
}

func TestConfigurationRetryAuthorization(t *testing.T) {
	t.Parallel()
	target := []device.Device{{ID: "ac"}}
	ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return false })
	if authorizeRetry(ctx, target) == nil {
		t.Error("retried without device authorization")
	}
	denied := errors.New("scope changed")
	ctx = collection.WithTargetGuard(t.Context(), func([]device.Device) error { return denied })
	if !errors.Is(authorizeRetry(ctx, target), denied) {
		t.Error("ignored selection guard")
	}
}
