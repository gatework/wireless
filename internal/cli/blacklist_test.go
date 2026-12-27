package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/wireless/vendors/h3c"
)

type blacklistDialer map[string]string

func (blacklistDialer) CheckCredentials(context.Context, device.Device) error { return nil }
func (d blacklistDialer) Open(ctx context.Context, dev device.Device, run func(context.Context, ops.Session) error) (error, error) {
	raw, ok := d[dev.ID]
	if !ok {
		return errors.New("offline"), nil
	}
	return run(ctx, &recordingSession{answers: map[string]string{h3c.CommandStaticBlacklist: raw}}), nil
}

func TestBlacklistCountsUnansweredControllers(t *testing.T) {
	t.Parallel()
	cmd := h3c.CommandStaticBlacklist
	var out, diag bytes.Buffer
	a := &app{env: Env{Stdout: &out, Stderr: &diag}, json: true}
	root := &cobra.Command{Use: "wireless"}
	root.SetOut(&out)
	targets := []device.Device{}
	for _, s := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		targets = append(targets, device.Device{ID: s, Mgmt: netip.MustParseAddr(s), Platform: h3c.Platform})
	}
	answers := blacklistDialer{"192.0.2.1": cmd + "\n0200-5e10-0001\n<AC>", "192.0.2.2": cmd + "\n<AC>", "192.0.2.4": "bad reply"}
	root.RunE = func(cmd *cobra.Command, _ []string) error {
		return a.blacklist(cmd.Context(), targets, answers, h3c.New(h3c.Options{}))
	}
	root.SilenceUsage, root.SilenceErrors = true, true
	a.invocation = ncli.Configure(root)
	root.SetArgs([]string{})
	if err := root.ExecuteContext(t.Context()); !errors.Is(err, errIncomplete) {
		t.Fatal(err)
	}
	var doc struct {
		Result struct {
			Controllers       int
			Answered, Unknown []string
			Entries, Absent   map[string][]string
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err, out.String())
	}
	r := doc.Result
	if r.Controllers != 4 || len(r.Answered) != 2 || len(r.Unknown) != 2 || len(r.Entries) != 1 || len(r.Entries["02:00:5e:10:00:01"]) != 1 || len(r.Absent["02:00:5e:10:00:01"]) != 1 || r.Absent["02:00:5e:10:00:01"][0] != "192.0.2.2" || diag.Len() == 0 {
		t.Fatalf("coverage %+v; stderr %s", r, diag.String())
	}
}
