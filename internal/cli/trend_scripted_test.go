//go:build scripted

package cli_test

import (
	"testing"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/cli"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/trend"
	"github.com/gatework/wireless/vendors/h3c"
)

func TestLive_historyOnlyTrend(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	all := fullSweep(t)
	l.run(cli.ExitOK, [][]step{all}, "collect", "--all")
	l.run(cli.ExitOK, [][]step{session(answer(t, h3c.CommandClients, "clients.txt"))}, "watch", "--all", "--rounds", "1")
	raw := l.run(cli.ExitIncomplete, nil, "trend", "--group-by", "ssid", "--top", "1")
	r := decode[trend.Report](t, raw).Result
	if len(r.Groups) != 1 || r.Current.ClientSamples != 2 || r.Current.APSamples != 1 || r.Previous.ClientSamples != 0 || r.Groups[0].Change.Weak != nil {
		t.Fatalf("history: %s", raw)
	}
	// A subsequent client-only watch must not shadow previous auth tables.
	doc := decode[wireless.Result](t, l.run(cli.ExitOK, nil, "find", stationMAC))
	if len(doc.Result.Clients) != 1 || len(doc.Result.Clients[0].Sessions) == 0 {
		t.Fatalf("station lookup lost evidence: %+v", doc.Result)
	}
	panel := decode[[]struct{ View wireless.ClientView }](t, l.run(cli.ExitOK, nil, "client", stationMAC))
	if len(panel.Result) != 1 || panel.Result[0].View.Radio == nil || len(panel.Result[0].View.Sessions) == 0 {
		t.Fatalf("point lookup lost covering table: %+v", panel.Result)
	}
	excluded := decode[trend.Report](t, l.run(cli.ExitIncomplete, nil, "trend", "--exclude", "hostname=AC-1"))
	if excluded.Result.Total != 0 || len(excluded.Result.Current.MissingControllers) != 0 {
		t.Fatal("excluded AC leaked into coverage")
	}
	empty := decode[trend.Report](t, l.run(cli.ExitIncomplete, nil, "trend", "--select", "site=elsewhere"))
	if empty.Result.Total != 0 {
		t.Fatal("empty selection widened to all devices")
	}
}

func TestTimelineReplaysOneMACWithoutDialing(t *testing.T) {
	t.Parallel()
	l := newLab(t, true)
	l.run(cli.ExitOK, [][]step{fullSweep(t)}, "collect", "--all")
	raw := l.run(cli.ExitOK, nil, "timeline", stationMAC, "--since", "24h")
	r := decode[workflow.StationTimeline](t, raw).Result
	var association, auth bool
	for _, event := range r.Events {
		if event.Collection == "" || event.DeviceKey == "" || event.ObservedAt.IsZero() {
			t.Fatalf("missing evidence: %+v", event)
		}
		switch event.Kind {
		case "association":
			association = event.AP == "AP-1F-01" && event.VLAN == 100
		case "authentication":
			auth = auth || event.AuthorizedVLAN == 120
		}
	}
	if !association || !auth || r.Incomplete {
		t.Fatalf("expected association and authorized VLAN: %s", raw)
	}
	const unseen = "0200-5eff-fffe"
	ordinary := decode[workflow.StationTimeline](t, l.run(cli.ExitOK, nil, "timeline", unseen)).Result
	if len(ordinary.Events) != 0 || ordinary.ClientSamples != 1 {
		t.Fatalf("default timeline changed: %+v", ordinary)
	}
	detailed := decode[workflow.StationTimeline](t, l.run(cli.ExitOK, nil, "timeline", unseen, "--include-absent")).Result
	if len(detailed.Events) != 1 || detailed.Events[0].Kind != "absent" || !detailed.Events[0].SourceDigest.Valid() || detailed.Incomplete {
		t.Fatalf("missing complete table evidence: %+v", detailed)
	}
	empty := decode[workflow.StationTimeline](t, l.run(cli.ExitIncomplete, nil, "timeline", stationMAC, "--select", "site=elsewhere"))
	if len(empty.Result.Events) != 0 {
		t.Fatal("empty selection widened to all controllers")
	}
}
