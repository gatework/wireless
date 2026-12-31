package operator

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestStationAccessProof(t *testing.T) {
	const mac = "02:00:5e:10:00:01"
	for _, tc := range []struct {
		name, value string
		want        wireless.ForwardingLocation
		gap         bool
	}{
		{"local", "AP", wireless.ForwardAtAP, false},
		{"central", "AC", wireless.ForwardAtController, false},
		{"unknown", "not configured", "", false},
		{"same name", "AP", wireless.ForwardAtAP, true},
		{"AP ID conflict", "AP", wireless.ForwardAtAP, true},
		{"stale", "AP", wireless.ForwardAtAP, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := fullRequest(t)
			m := &req.Member
			ap, cl := &m.Capture.Outputs[1], &m.Capture.Outputs[2]
			cl.Raw = strings.Replace(cl.Raw, " AP ID ", " Forwarding location : "+tc.value+"\n AP ID ", 1)
			switch tc.name {
			case "same name":
				ap.Raw = strings.Replace(ap.Raw, "AP-2F-01", "ap-1f-01", 1)
			case "AP ID conflict":
				cl.Raw = strings.Replace(cl.Raw, "AP ID                             : 3", "AP ID                             : 9", 1)
			case "stale":
				ap.RecordedAt = ap.RecordedAt.Add(-time.Hour)
			}
			m.Receipt = ops.Receipt(m.Device, h3c.New(h3c.Options{}), wireless.Dimensions(), m.Capture, cache.SourceCollected, nil)
			m.Locations = []environment.Location{{DeviceKey: req.DeviceKey, ObservationID: environment.ObservationID(req.Ref.ID, req.DeviceKey, 2), Subject: mac, Kind: "wireless_association", Location: "AP-1F-01", ObservedAt: cl.RecordedAt}}
			root := replaytest.Publish(t, req)
			path, err := environment.Path(root, req.Ref.Environment)
			if err != nil {
				t.Fatal(err)
			}
			out, err := DiagnoseStation(t.Context(), AssociationRequest{DBPath: path, CollectionID: req.Ref.ID, Subject: mac})
			if err != nil || !out.AssociationVerified || len(out.Associations.Candidates) != 1 {
				t.Fatalf("station unavailable %v %v", out.Reasons, err)
			}
			c := out.Associations.Candidates[0]
			a := c.Attachment
			if a.Forwarding != tc.want || (a.Gap != "") != tc.gap || (!tc.gap && (a.MAC.String() != "02:00:5e:20:00:10" || a.ObservationID != environment.ObservationID(req.Ref.ID, req.DeviceKey, 1) || !a.ObservedAt.Equal(ap.RecordedAt))) || tc.gap && !a.MAC.IsZero() {
				t.Fatalf("attachment %+v", a)
			}
			wire, err := json.Marshal(c)
			if err != nil || strings.Contains(string(wire), "02:00:5e:20:00:10") || strings.Contains(string(wire), "SN0001") {
				t.Fatal("private AP evidence disclosed")
			}
		})
	}
}
