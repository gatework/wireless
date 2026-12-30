package wireless_test

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

func tunnelSnapshots() (*wireless.Snapshot, *wireless.Snapshot) {
	station := mac("0200-5e10-0001")
	controller := func(host string, id int, role wireless.TunnelRole) *wireless.Snapshot {
		s := wireless.NewSnapshot(wireless.Controller{Host: host}, time.Time{})
		s.AccessPoints = observation(wireless.DimensionAccessPoints,
			wireless.AccessPoint{ID: id, Name: "lobby", Serial: "SN001", Model: "WA", MAC: mac("0200-5e20-0010"), State: wireless.APRun, TunnelRole: role},
			wireless.AccessPoint{ID: id + 1, Name: "spare", Serial: "SN002", State: wireless.APIdle, TunnelRole: wireless.TunnelIdle})
		s.Clients = observation(wireless.DimensionClients, wireless.Client{MAC: station, Username: "alice", APName: "lobby", APID: id, SSID: "Corp", RadioID: 1, BSSID: mac("0200-5e20-0011"), VLAN: 100, IPv4: netip.MustParseAddr("192.0.2.100"), UserAuth: "802.1x"})
		s.Dot1X = observation(wireless.DimensionDot1X, wireless.AuthSession{Kind: wireless.AuthDot1X, MAC: station, Username: "alice"})
		return s
	}
	return controller("192.0.2.2", 3, wireless.TunnelMaster), controller("192.0.2.1", 17, wireless.TunnelBackup)
}

func TestServiceViewSeparatesReadAndActionEvidence(t *testing.T) {
	t.Parallel()
	a, b := tunnelSnapshots()
	b.Clients.Facts[0].RSSI = 25
	b.Clients.ObservedAt = b.Clients.ObservedAt.Add(wireless.TunnelWindow)
	station := &a.Clients.Facts[0]
	for _, sources := range [][]*wireless.Snapshot{{a, b}, {b, a}} {
		raw := wireless.NewIndex(sources...)
		ix := raw.ServiceView(nil)
		v := ix.Tunnels()
		if got, want := v.Totals(), (wireless.TunnelTotals{APRows: 4, APs: 2, RunningRows: 2, RunningAPs: 1, BackupReplicas: 1, IdleReplicas: 1, ClientRows: 2, Associations: 1, ClientReplicas: 1}); got != want {
			t.Fatalf("totals = %+v, want %+v", got, want)
		}
		if v.PeerHost(&a.AccessPoints.Facts[0]) != b.Controller.Host || v.PeerHost(&b.AccessPoints.Facts[0]) != a.Controller.Host || v.PeerHost(&a.AccessPoints.Facts[1]) != "" {
			t.Fatal("peer evidence lost or invented")
		}
		for _, word := range []string{"alice", "192.0.2.100", station.MAC.H3C()} {
			got := find(t, ix, word)
			if len(got.Clients) != 1 || got.Clients[0].Client != station || len(got.Clients[0].Elsewhere) != 0 || len(got.Sessions) != 0 {
				t.Fatalf("lookup %s: %+v", word, got)
			}
			q, err := wireless.ParseQuery(word)
			if err != nil {
				t.Fatal(err)
			}
			targets := ix.Resolve(q)
			if len(targets) != 1 || !reflect.DeepEqual(targets, raw.Resolve(q)) || !targets[0].Ambiguous && len(targets[0].Online) != 2 {
				t.Fatalf("read projection altered physical action targets: %+v", targets)
			}
		}
		q, _ := wireless.ParseQuery("lobby")
		if aps := ix.FindAPs(q); len(aps) != 1 || aps[0].Controller != a.Controller || len(aps[0].Clients) != 1 {
			t.Fatalf("AP detail: %+v", aps)
		}
		if len(slices.Collect(ix.AccessPoints())) != 2 || len(slices.Collect(ix.Associations())) != 1 || len(slices.Collect(ix.Clients())) != 1 ||
			len(ix.Controllers(station.MAC)) != 1 || len(ix.ClientLinks(b)) != 1 || len(slices.Collect(raw.Clients())) != 2 || len(slices.Collect(raw.AccessPoints())) != 4 ||
			!slices.Equal(ix.Snapshots(), sources) || raw.Tunnels().Totals().ClientReplicas != 0 {
			t.Fatal("projection modified or leaked physical rows")
		}
		owners := 0
		for owner, c := range ix.IPv4Owners(station.IPv4) {
			if owner != a.Controller || c != station {
				t.Fatal("wrong address owner")
			}
			owners++
		}
		if owners != 1 {
			t.Fatalf("owners = %d", owners)
		}
	}
}

func TestTunnelEvidenceGapsKeepBothAPs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(*wireless.Snapshot, *wireless.Snapshot)
	}{
		{"name drift", func(_, b *wireless.Snapshot) { b.AccessPoints.Facts[0].Name = "other" }},
		{"model drift", func(_, b *wireless.Snapshot) { b.AccessPoints.Facts[0].Model = "other" }},
		{"missing serial", func(_, b *wireless.Snapshot) { b.AccessPoints.Facts[0].Serial = "" }},
		{"placeholder", func(a, b *wireless.Snapshot) {
			a.AccessPoints.Facts[0].Serial, b.AccessPoints.Facts[0].Serial = "0000", "0000"
		}},
		{"missing MAC", func(_, b *wireless.Snapshot) { b.AccessPoints.Facts[0].MAC = wireless.MAC{} }},
		{"other MAC", func(_, b *wireless.Snapshot) { b.AccessPoints.Facts[0].MAC[5]++ }},
		{"dual master", func(_, b *wireless.Snapshot) { b.AccessPoints.Facts[0].TunnelRole = wireless.TunnelMaster }},
		{"dual backup", func(a, _ *wireless.Snapshot) { a.AccessPoints.Facts[0].TunnelRole = wireless.TunnelBackup }},
		{"unlabeled stack", func(a, b *wireless.Snapshot) {
			a.AccessPoints.Facts[0].TunnelRole, b.AccessPoints.Facts[0].TunnelRole = "", ""
		}},
		{"not running", func(_, b *wireless.Snapshot) { b.AccessPoints.Facts[0].State = wireless.APIdle }},
		{"same host", func(a, b *wireless.Snapshot) { b.Controller = a.Controller }},
		{"partial AP table", func(_, b *wireless.Snapshot) { b.AccessPoints.Status = evidence.StatusPartial }},
		{"no timestamp", func(_, b *wireless.Snapshot) { b.AccessPoints.ObservedAt = time.Time{} }},
		{"old AP table", func(_, b *wireless.Snapshot) {
			b.AccessPoints.ObservedAt = b.AccessPoints.ObservedAt.Add(wireless.TunnelWindow + 1)
		}},
		{"ambiguous ID", func(_, b *wireless.Snapshot) { b.AccessPoints.Facts[1].ID = b.AccessPoints.Facts[0].ID }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b := tunnelSnapshots()
			tc.change(a, b)
			got := wireless.ReconcileTunnels([]*wireless.Snapshot{b, nil, a}).Totals()
			if got.APs != 4 || got.Associations != 2 {
				t.Fatal(got)
			}
		})
	}
}

func TestTunnelAssociationConflictsRemainVisible(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(*wireless.Snapshot, *wireless.Client)
	}{
		{"SSID", func(_ *wireless.Snapshot, c *wireless.Client) { c.SSID = "Other" }},
		{"BSSID", func(_ *wireless.Snapshot, c *wireless.Client) { c.BSSID[5]++ }},
		{"unknown BSSID", func(_ *wireless.Snapshot, c *wireless.Client) { c.BSSID = wireless.MAC{} }},
		{"AP ID", func(_ *wireless.Snapshot, c *wireless.Client) { c.APID++ }},
		{"radio", func(_ *wireless.Snapshot, c *wireless.Client) { c.RadioID++ }},
		{"VLAN", func(_ *wireless.Snapshot, c *wireless.Client) { c.VLAN++ }},
		{"user", func(_ *wireless.Snapshot, c *wireless.Client) { c.Username = "bob" }},
		{"IP", func(_ *wireless.Snapshot, c *wireless.Client) { c.IPv4 = c.IPv4.Next() }},
		{"bad IP", func(_ *wireless.Snapshot, c *wireless.Client) { c.IPv4State = wireless.AddressInvalid }},
		{"partial", func(s *wireless.Snapshot, _ *wireless.Client) { s.Clients.Status = evidence.StatusPartial }},
		{"time span", func(s *wireless.Snapshot, _ *wireless.Client) { s.Clients.ObservedAt = s.Clients.ObservedAt.Add(-1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b := tunnelSnapshots()
			a.Clients.ObservedAt = a.Clients.ObservedAt.Add(wireless.TunnelWindow)
			tc.change(b, &b.Clients.Facts[0])
			ix := wireless.NewIndex(a, b).ServiceView(nil)
			if got := ix.Tunnels().Totals(); got.Associations != 2 || got.APs != 2 || len(ix.Controllers(a.Clients.Facts[0].MAC)) != 2 {
				t.Fatal(got)
			}
		})
	}
}

func TestTunnelThirdClaimsAndSingleSidedEvidence(t *testing.T) {
	t.Parallel()
	a, b := tunnelSnapshots()
	third := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.3"}, time.Time{})
	third.Clients = observation(wireless.DimensionClients, a.Clients.Facts[0])
	third.Clients.Status = evidence.StatusPartial
	for _, sources := range [][]*wireless.Snapshot{{a, b, third}, {third, b, a}, {b, third, a}} {
		if got := wireless.ReconcileTunnels(sources).Totals(); got.Associations != 3 || got.APs != 2 {
			t.Fatal(got)
		}
	}
	third.AccessPoints = observation(wireless.DimensionAccessPoints, a.AccessPoints.Facts[0])
	third.AccessPoints.Status = evidence.StatusPartial
	if got := wireless.ReconcileTunnels([]*wireless.Snapshot{a, b, third}).Totals(); got.APs != 5 {
		t.Fatal(got)
	}
	if got := wireless.ReconcileTunnels([]*wireless.Snapshot{b}).Totals(); got.APs != 2 || got.UnpairedBackups != 1 || got.Associations != 1 {
		t.Fatal(got)
	}
	a.Clients.Facts = nil
	if got := wireless.ReconcileTunnels([]*wireless.Snapshot{a, b}).Totals(); got.Associations != 1 || got.ClientReplicas != 0 {
		t.Fatal(got)
	}
}

func TestTunnelRolesMayDifferByAP(t *testing.T) {
	t.Parallel()
	a, b := tunnelSnapshots()
	for _, s := range []*wireless.Snapshot{a, b} {
		ap := &s.AccessPoints.Facts[1]
		ap.MAC, ap.State, ap.TunnelRole = mac("0200-5e20-0020"), wireless.APRun, wireless.TunnelBackup
		if s == b {
			ap.TunnelRole = wireless.TunnelMaster
		}
		c := s.Clients.Facts[0]
		c.MAC[5]++
		c.APID, c.APName = ap.ID, ap.Name
		c.BSSID[5]++
		s.Clients.Facts = append(s.Clients.Facts, c)
	}
	ix := wireless.NewIndex(a, b).ServiceView(nil)
	if got := ix.Tunnels().Totals(); got.BackupReplicas != 2 || got.ClientReplicas != 2 || got.Associations != 2 {
		t.Fatal(got)
	}
	if got := slices.Collect(ix.Clients()); len(got) != 2 || got[0].Client != &a.Clients.Facts[0] || got[1].Client != &b.Clients.Facts[1] {
		t.Fatal("selected one controller for all APs")
	}
}

func TestServiceViewUsesOriginalBatchPerDimension(t *testing.T) {
	t.Parallel()
	a, b := tunnelSnapshots()
	ix := wireless.NewIndex(a, b)
	sources := map[string]wireless.TunnelSource{
		a.Controller.Host: {APs: "inventory", Clients: "watch"},
		b.Controller.Host: {APs: "inventory", Clients: "watch"},
	}
	if got := ix.ServiceView(sources).Tunnels().Totals(); got.APs != 2 || got.Associations != 2 {
		t.Fatal(got)
	}
	sources[b.Controller.Host] = wireless.TunnelSource{APs: "another", Clients: "watch"}
	if got := ix.ServiceView(sources).Tunnels().Totals(); got.APs != 4 || got.Associations != 2 {
		t.Fatal(got)
	}
	sources[a.Controller.Host] = wireless.TunnelSource{APs: "another", Clients: "another"}
	sources[b.Controller.Host] = sources[a.Controller.Host]
	if got := ix.ServiceView(sources).Tunnels().Totals(); got.APs != 2 || got.Associations != 1 {
		t.Fatal(got)
	}
}

func TestServiceViewKeepsEvidenceOnlyVisibleOnBackup(t *testing.T) {
	t.Parallel()
	a, b := tunnelSnapshots()
	bssid := mac("0200-5e10-0024")
	b.AccessPoints.Facts[0].Radios = []wireless.Radio{{ID: 1, BSSID: bssid}}
	a.Clients.Facts[0].Username, b.Clients.Facts[0].Username = "", ""
	a.Dot1X.Facts = nil
	ix := wireless.NewIndex(a, b).ServiceView(nil)
	if r := find(t, ix, bssid.String()); len(r.APs) != 1 || r.APs[0].Controller != b.Controller {
		t.Fatal("lost radio visible only on backup", r)
	}
	q, err := wireless.ParseQuery(bssid.String())
	if err != nil {
		t.Fatal(err)
	}
	if rows := ix.FindAPs(q); len(rows) != 1 || len(rows[0].Clients) != 1 || rows[0].Clients[0].Controller != b.Controller {
		t.Fatal("a backup-only radio search must report its local association")
	}
	if r := find(t, ix, "alice"); len(r.Clients) != 0 || len(r.Sessions) != 1 || r.Sessions[0].Controller != b.Controller {
		t.Fatal("lost username visible only in backup session", r)
	}
}

func TestTargetedLookupCannotReplaceFullStationTable(t *testing.T) {
	t.Parallel()
	for _, status := range []evidence.Status{evidence.StatusComplete, evidence.StatusPartial} {
		a, b := tunnelSnapshots()
		b.Clients.Status = status
		b.Station = &wireless.StationCoverage{
			MAC: b.Clients.Facts[0].MAC, ObservedAt: b.Clients.ObservedAt,
			Association: evidence.StatusComplete, Peers: status,
		}
		for _, sources := range [][]*wireless.Snapshot{{a, b}, {b, a}} {
			got := wireless.ReconcileTunnels(sources).Totals()
			if got.ClientReplicas != 0 || got.Associations != 2 || got.BackupReplicas != 1 {
				t.Errorf("targeted %v: %+v", status, got)
			}
		}
	}
}

func TestIdleRegistrationRejectsConflictingHardware(t *testing.T) {
	t.Parallel()
	for _, both := range []bool{false, true} {
		a, b := tunnelSnapshots()
		m := mac("0200-5e20-0020")
		a.AccessPoints.Facts[1].MAC = m
		if both {
			b.AccessPoints.Facts[1].MAC = m
		}
		third := wireless.NewSnapshot(wireless.Controller{Host: "192.0.2.3"}, time.Time{})
		third.AccessPoints = observation(wireless.DimensionAccessPoints, wireless.AccessPoint{Name: "other", Serial: "OTHER", MAC: m})
		third.AccessPoints.Status = evidence.StatusPartial
		if got := wireless.ReconcileTunnels([]*wireless.Snapshot{b, a}).Totals(); got.IdleReplicas != 1 {
			t.Errorf("nonconflicting idle MACs should pair: %+v", got)
		}
		for _, sources := range [][]*wireless.Snapshot{{a, b, third}, {third, b, a}} {
			if got := wireless.ReconcileTunnels(sources).Totals(); got.APs != 4 || got.IdleReplicas != 0 || got.BackupReplicas != 1 {
				t.Errorf("ambiguous hardware both=%v: %+v", both, got)
			}
		}
	}
}

func TestControllerViewsRetainLocalRows(t *testing.T) {
	t.Parallel()
	a, b := tunnelSnapshots()
	ix := wireless.NewIndex(a, b).ServiceView(nil)
	for _, s := range []*wireless.Snapshot{a, b} {
		for _, rows := range [][]wireless.ClientView{slices.Collect(ix.ClientsOn(s.Controller.Host)), slices.Collect(ix.AssociationsOn(s.Controller.Host))} {
			if len(rows) != 1 || rows[0].Controller != s.Controller || rows[0].Client != &s.Clients.Facts[0] {
				t.Fatalf("controller scope dropped a local row on %s", s.Controller.Host)
			}
		}
	}
	if len(slices.Collect(ix.Clients())) != 1 || len(slices.Collect(ix.Associations())) != 1 || ix.Physical().Tunnels().Totals().Associations != 2 {
		t.Fatal("reading physical rows changed the fleet view")
	}
}

func TestAPDetailRetainsStandbyOnlyEvidence(t *testing.T) {
	t.Parallel()
	a, b := tunnelSnapshots()
	local := b.Clients.Facts[0]
	local.MAC[5]++
	local.RSSI = 9
	b.Clients.Facts = append(b.Clients.Facts, local)
	q, err := wireless.ParseQuery("lobby")
	if err != nil {
		t.Fatal(err)
	}
	for _, sources := range [][]*wireless.Snapshot{{a, b}, {b, a}} {
		ix := wireless.NewIndex(sources...).ServiceView(nil)
		details := ix.FindAPs(q)
		if len(details) != 2 || len(ix.Find(q).APs) != 1 {
			t.Fatalf("expected one AP and two independent reporting sources, got %d details", len(details))
		}
		for i, d := range details {
			s := sources[i]
			if d.Controller != s.Controller || len(d.Clients) != 1 || d.Clients[0].Controller != d.Controller ||
				d.Clients[0].Client != &s.Clients.Facts[len(s.Clients.Facts)-1] || d.Clients[0].AP != d.AP || len(d.Clients[0].Elsewhere) != 0 {
				t.Fatalf("detail %d reassigned an association or exposed a replica", i)
			}
		}
	}
}

func TestRoleConflictRequiresComparableHardware(t *testing.T) {
	t.Parallel()
	for _, role := range []wireless.TunnelRole{wireless.TunnelMaster, wireless.TunnelBackup} {
		t.Run(role.String(), func(t *testing.T) {
			t.Parallel()
			a, b := tunnelSnapshots()
			left, right := &a.AccessPoints.Facts[0], &b.AccessPoints.Facts[0]
			left.TunnelRole, right.TunnelRole = role, role
			view := wireless.ReconcileTunnels([]*wireless.Snapshot{a, b})
			if view.RoleConflict(left) != right || view.RoleConflict(right) != left || view.APReplica(left) ||
				view.APReplica(right) || view.PeerHost(right) != "" || view.Totals().APRows != view.Totals().APs {
				t.Fatal("conflict should retain both rows and cannot corroborate an idle pair")
			}
			sources := map[string]wireless.TunnelSource{a.Controller.Host: {APs: "a"}, b.Controller.Host: {APs: "b"}}
			if wireless.NewIndex(a, b).ServiceView(sources).Tunnels().RoleConflict(left) != nil {
				t.Fatal("merged incompatible collections")
			}
			b.AccessPoints.ObservedAt = b.AccessPoints.ObservedAt.Add(wireless.TunnelWindow + time.Second)
			if wireless.ReconcileTunnels([]*wireless.Snapshot{a, b}).RoleConflict(left) != nil {
				t.Fatal("time skew mistaken for role conflict")
			}
			b.AccessPoints.ObservedAt = a.AccessPoints.ObservedAt
			right.Serial = "SN003"
			if wireless.ReconcileTunnels([]*wireless.Snapshot{a, b}).RoleConflict(left) != nil {
				t.Fatal("compared different hardware")
			}
		})
	}
}
