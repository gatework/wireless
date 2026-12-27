//go:build scripted

package cli_test

import (
	"testing"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestLive_roamPointNeedsNoPeerListing(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	reads := session(oneStation(readStation),
		answer(t, h3c.CommandAccessPoints, "aps.txt"),
		answer(t, h3c.CommandConfiguration, "config.txt"),
		answer(t, "display wlan mobility roam-track mac-address "+stationMAC, "roamtrack.txt"))
	doc := decode[[]roam.Track](t, l.run(cli.ExitOK, [][]step{reads}, "roam", stationMAC, "--live"))
	if len(doc.Result) != 1 || doc.Result[0].Sightings != 2 || len(doc.Freshness.Roaming) != 1 || doc.Freshness.Roaming[0].Status != "complete" {
		t.Fatalf("association or mobility evidence lost: %+v", doc)
	}
	for _, dim := range receipt(t, doc.Freshness).Dimensions {
		if dim.Dimension == wireless.DimensionClients && (!dim.Status.Complete() || len(dim.Commands) != 2) {
			t.Fatalf("unexpected client scope: %+v", dim)
		}
	}
}
