//go:build scripted

package cli_test

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gatework/net-connector/transport"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/cli"
)

// Refuse before login. Capture the actual budget at the transport boundary.
type collectionTransport struct {
	seen atomic.Pointer[budget.Budget]
}

func (d *collectionTransport) Dial(ctx context.Context, _ transport.Target, _ transport.Auth, _ transport.Window) (transport.Connection, error) {
	d.seen.Store(budget.FromContext(ctx))
	return transport.Connection{}, failure.New(failure.CodeAuth, "fixture")
}

func TestCollectAdmission(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		service       bool
		parallel      string
		targets, want int
	}{
		{"settings", false, "", 6, 5},
		{"flag capped by selection", false, "50", 6, 6},
		{"50 active controllers", false, "50", 51, 50},
		{"hosted", true, "50", 6, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			settings := filepath.Join(home, "wireless.yml")
			var body strings.Builder
			body.WriteString("parallel: 5\ncontrollers:\n")
			for i := 1; i <= tc.targets; i++ {
				fmt.Fprintf(&body, "  - {id: ac-%d, host: 192.0.2.%d, name: AC-%d}\n", i, i, i)
			}
			if err := os.WriteFile(settings, []byte(body.String()), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"collect", "--all", "--settings", settings, "--quiet", "--json"}
			if tc.parallel != "" {
				args = append(args, "--parallel", tc.parallel)
			}
			env := []string{"NC_DEVICE_USERNAME=fixture", "NC_DEVICE_PASSWORD=fixture"}
			if tc.service {
				env = append(env, "GATEWORK_SERVICE_LIMITS=1")
			}
			var d collectionTransport
			var out, diag bytes.Buffer
			code := cli.Run(t.Context(), args, cli.Env{
				Home: home, Environ: env, Stdout: &out, Stderr: &diag,
				Configure: func(o *bootstrap.Options) { o.Transport, o.DisableRecording = &d, true },
			})
			b := d.seen.Load()
			if code == cli.ExitOK || b == nil {
				t.Fatalf("expected budgeted dial failure, exit %d: %s", code, &diag)
			}
			addr := netip.MustParseAddr("192.0.2.1")
			for i := 0; i <= tc.want; i++ {
				_, release, err := b.TryAcquire(t.Context(), addr, 64<<20)
				addr = addr.Next()
				if err == nil {
					defer release()
				}
				if (err == nil) != (i < tc.want) {
					t.Fatalf("dialogue %d, want capacity %d: %v", i+1, tc.want, err)
				}
			}
		})
	}
}
