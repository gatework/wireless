package operator

import (
	"strings"
	"testing"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestResolveStationAccount(t *testing.T) {
	for _, tc := range []struct{ account, mode, reason string }{
		{"alice", "exact", ""}, {"ali", "substring", "account_not_found"}, {"Alice", "case", "account_not_found"},
		{"alice", "shared", "ambiguous_account"}, {"alice", "stale", "incomplete_account_scope"},
		{"02:00:5e:10:00:01", "literal", "account_not_found"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			req := fullRequest(t)
			m := &req.Member
			source := cache.SourceCollected
			switch tc.mode {
			case "shared":
				clients := &m.Capture.Outputs[2]
				clients.Raw = strings.Replace(clients.Raw, "06-00-5e-10-00-02", "alice", 1)
			case "stale":
				source = cache.SourceReused
			}
			m.Receipt = ops.Receipt(m.Device, h3c.New(h3c.Options{}), wireless.Dimensions(), m.Capture, source, nil)
			path, err := environment.Path(replaytest.Publish(t, req), req.Ref.Environment)
			if err != nil {
				t.Fatal(err)
			}
			lookup := AssociationRequest{DBPath: path, CollectionID: req.Ref.ID, Subject: tc.account}
			got, err := ResolveStationAccount(t.Context(), lookup)
			if err != nil || got.Reason != tc.reason {
				t.Fatalf("lookup: %+v, %v", got, err)
			}
			if tc.reason == "" {
				if got.MAC != "02:00:5e:10:00:01" || len(got.Evidence) == 0 || got.FirstObservedAt.IsZero() {
					t.Fatal(got)
				}
			} else if got.MAC != "" || len(got.Evidence) > 0 {
				t.Fatal("incomplete identity disclosed")
			}
			lookup.Subject = "private-login\n"
			if _, err := ResolveStationAccount(t.Context(), lookup); err == nil || strings.Contains(err.Error(), "private-login") {
				t.Fatal("invalid account was accepted or disclosed")
			}
		})
	}
}
