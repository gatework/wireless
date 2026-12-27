package controller_test

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/netops/v2/capture"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
	"github.com/gatework/wireless/controller"
)

func profile(t *testing.T) controller.Profile {
	t.Helper()
	p, ok := controller.Lookup(controller.H3C)
	if !ok {
		t.Fatal("missing profile")
	}
	return p
}

func TestProfileCommandsAndActions(t *testing.T) {
	t.Parallel()
	if p, ok := controller.Lookup("unknown"); ok || len(p.CollectCommands(wireless.DimensionClients)) != 0 {
		t.Fatal("unknown controller selected")
	}
	p := profile(t)
	commands := p.CollectCommands(wireless.DimensionAccessPoints, wireless.DimensionAccessPoints, wireless.DimensionAccessPoints)
	if len(commands) != 1 || commands[0] != "display wlan ap all verbose" {
		t.Fatalf("AP and radio reads = %q", commands)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if snap, err := p.DecodeContext(ctx, capture.Capture{}); !errors.Is(err, context.Canceled) || snap != nil {
		t.Fatalf("canceled decode: snapshot=%v err=%v", snap != nil, err)
	}
	mac, err := wireless.ParseMAC("0200-5e10-0001")
	if err != nil {
		t.Fatal(err)
	}
	script, err := p.Render(action.KindUnblock, mac)
	if err != nil || script.Readback == "" || len(script.Commands) == 0 {
		t.Fatalf("unblock script=%v err=%v", script, err)
	}
	if _, err := p.Observe(action.KindUnblock, mac, "truncated response"); err == nil {
		t.Fatal("accepted incomplete confirmation")
	}
}
