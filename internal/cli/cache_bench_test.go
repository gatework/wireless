package cli

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

// BenchmarkFixedAuthRead compares the same controller export with and without
// projection. Body bytes exclude sidecar metadata, which both paths inspect.
func BenchmarkFixedAuthRead(b *testing.B) {
	c := authBenchFixture(b)
	d := device.Device{Mgmt: c.Host, Platform: h3c.Platform}.Normalize()
	inv, _ := device.New([]device.Device{d})
	src := b.TempDir()
	c.DeviceKey = "" // bind the exported observations to the benchmark inventory
	if err := snapshot.WriteExport(b.Context(), filepath.Join(src, c.Host.String()), "benchmark", d, c); err != nil {
		b.Fatal(err)
	}
	_, set, err := snapshot.ImportSet(b.Context(), b.TempDir(), "benchmark", inv, src, false)
	if err != nil {
		b.Fatal(err)
	}
	v := h3c.New(h3c.Options{})
	for _, tc := range []struct {
		name string
		dims []evidence.Dimension
	}{{"all", nil}, {"auth", []evidence.Dimension{wireless.DimensionDot1X, wireless.DimensionMAC}}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			var result capture.Capture
			a := app{}
			for b.Loop() {
				var err error
				result, _, err = a.fixedCapture(b.Context(), set, v, d, tc.dims)
				if err != nil {
					b.Fatal(err)
				}
			}
			bytes := 0
			for _, o := range result.Outputs {
				bytes += len(o.Raw)
			}
			b.ReportMetric(float64(bytes), "body-B/op")
			b.ReportMetric(float64(len(result.Outputs)), "bodies/op")
		})
	}
}

// authBenchFixture supplies a reproducible export when no private snapshot is selected.
func authBenchFixture(b *testing.B) capture.Capture {
	b.Helper()
	if dir := os.Getenv("WIRELESS_BENCH_DEVICE_DIR"); dir != "" {
		c, err := snapshot.ReadDir(b.Context(), dir)
		if err != nil {
			b.Fatal(err)
		}
		return c
	}
	host := netip.MustParseAddr("192.0.2.1")
	large := strings.Repeat("AP fixture row\n", 1<<18)
	c := capture.Capture{Host: host, Prompt: "<AC>"}
	for _, command := range []string{h3c.CommandDot1X, h3c.CommandMAC, h3c.CommandConfiguration, h3c.CommandAccessPoints, h3c.CommandBSS} {
		body := "Total connections: 0\n"
		if command == h3c.CommandAccessPoints || command == h3c.CommandBSS {
			body = large
		}
		c.Outputs = append(c.Outputs, capture.Output{Command: command, Raw: body, Prompt: c.Prompt, RecordedAt: time.Unix(1, 0)})
	}
	return c
}
