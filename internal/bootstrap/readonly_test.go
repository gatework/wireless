package bootstrap_test

import (
	"testing"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/vendors"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

// Exercise actual generated controller and client probes against the same
// read classifier used by Show and Collect.
func TestControllerReadCommands(t *testing.T) {
	t.Parallel()
	drv, err := vendors.Builtin().Lookup(h3c.Platform)
	if err != nil {
		t.Fatal(err)
	}
	mac := wireless.MAC{2, 0, 0, 0, 0, 1}
	controller := h3c.New(h3c.Options{})
	station := controller.ForStation(mac)
	cmds := append(controller.CollectCommands(), station.CollectCommands()...)
	cmds = append(cmds, h3c.CommandStaticBlacklist, h3c.RoamTrackCommand(mac), station.RadioClientsCommand(wireless.Client{MAC: mac, APName: "ap-1", RadioID: 1}))
	for _, cmd := range cmds {
		if !connector.ReadOnly(drv, cmd) {
			t.Errorf("controller read refused: %q", cmd)
		}
	}
}
