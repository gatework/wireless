package diagnose_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
)

func TestClientEvidenceUsesOriginatingSnapshot(t *testing.T) {
	t.Parallel()
	target := wireless.Client{MAC: mac("0200-5e10-0001"), APName: "missing", RadioID: 1, SSID: "Corp", RSSI: 32, Online: time.Hour}
	ix, _ := station(target, func(s *wireless.Snapshot) {
		s.Controller.Name = "partial"
		s.AccessPoints.Status = evidence.StatusPartial
	})
	partial := ix.Snapshots()[0]
	ix, _ = station(wireless.Client{MAC: mac("0200-5e10-0002")}, func(s *wireless.Snapshot) { s.Controller.Name = "complete" })
	other := ix.Snapshots()[0]
	d, err := diagnose.New(diagnose.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		in   []*wireless.Snapshot
	}{
		{"one", []*wireless.Snapshot{partial}},
		{"partial_first", []*wireless.Snapshot{partial, other}},
		{"partial_second", []*wireless.Snapshot{other, partial}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ix := wireless.NewIndex(tc.in...)
			for v := range ix.Clients() {
				if v.Client.MAC != target.MAC {
					continue
				}
				got := codes(d.Client(ix, &v, nil))
				if slices.Contains(got, diagnose.CodeAPUnknown) || !slices.Contains(got, diagnose.CodeEvidencePartial) {
					t.Errorf("partial AP table changed conclusion when a different same-address view was added: %v", got)
				}
				return
			}
			t.Fatal("target not found")
		})
	}
}
