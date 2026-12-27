package inspect_test

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/vendors/h3c"
)

// Publish a synthetic observation to a temporary environment. No transport,
// inventory file or device credentials are needed.
func ExampleReader_Radios() {
	ctx := context.Background()
	root, err := os.MkdirTemp("", "wireless-example-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(root)

	raw, err := os.ReadFile("../vendors/h3c/testdata/aps.txt")
	if err != nil {
		panic(err)
	}
	d := device.Device{ID: "ac1", Platform: h3c.Platform, Mgmt: netip.MustParseAddr("192.0.2.1")}
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: h3c.CommandAccessPoints, Raw: string(raw), RecordedAt: at}}}
	dims := []evidence.Dimension{wireless.DimensionAccessPoints}
	receipt := ops.Receipt(d, h3c.New(h3c.Options{}), dims, c, cache.SourceCollected, nil)
	batch := environment.Collection{Module: "wireless", ID: "demo", Started: at, Finished: at,
		Devices: []environment.Member{{Device: d, Capture: c, Receipt: receipt}}}
	if err := environment.Publish(ctx, root, "lab", batch); err != nil {
		panic(err)
	}
	path, err := environment.Path(root, "lab")
	if err != nil {
		panic(err)
	}

	r := inspect.Reader{Path: path, Environment: "lab", Devices: []device.Device{d}}
	page, err := r.Radios(ctx, inspect.Query{CollectionID: "demo", Limit: 1})
	if err != nil {
		panic(err)
	}
	if len(page.Gaps) > 0 || len(page.Rows) == 0 || page.Rows[0].Usage == nil {
		fmt.Println("measurement unavailable")
		return
	}
	fmt.Println(page.Total, page.Rows[0].Object.RadioID, *page.Rows[0].Usage)
	// Output: 2 1 82
}
