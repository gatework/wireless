package cli

import (
	"testing"

	"github.com/gatework/wireless"
)

func TestAPDetailsRetainSnapshotIdentity(t *testing.T) {
	t.Parallel()
	controller := func(name string, id int) *wireless.Snapshot {
		s := &wireless.Snapshot{Controller: wireless.Controller{Host: "192.0.2.1", Name: name}}
		s.AccessPoints.Facts = []wireless.AccessPoint{{Name: "shared", ID: id}}
		s.Clients.Facts = []wireless.Client{{MAC: wireless.MAC{2, 0, 0, 0, 0, 1}, APName: "shared", APID: id, RSSI: 10}}
		s.BSS.Facts = []wireless.BSS{{APName: "shared", VLAN: id}}
		return s
	}
	first, second, bad := controller("before", 1), controller("after", 2), controller("replaced", 3)
	bad.Clients.Facts[0].APID = 4
	ix := wireless.NewIndex(first, second, bad)
	a := &app{}
	q, _ := wireless.ParseQuery("shared")
	got := ix.FindAPs(q)
	if len(got) != 3 {
		t.Fatalf("found %d APs", len(got))
	}
	for i, d := range got[:2] {
		if len(d.BSS) != 1 || d.BSS[0].VLAN != i+1 || len(d.Clients) != 1 || d.Clients[0].AP != d.AP {
			t.Fatal(d)
		}
	}
	if d := got[2]; !d.APConflict || len(d.Clients) != 0 || len(d.BSS) != 0 {
		t.Fatal(d)
	}
	if len(a.weakAPs(ix, 10)) != 0 || len(a.weakAPs(ix, 11)) != 2 {
		t.Fatal("weak filter crossed identity or included equal RSSI")
	}
}

func TestCapacityDisplay(t *testing.T) {
	t.Parallel()
	c := wireless.APCapacity{Licenses: 8}
	if licenseCell(c) != "0/8" {
		t.Fatal("measured zero missing")
	}
	c.LicensesRemainingUnknown = true
	if licenseCell(c) != "-/8" {
		t.Fatal("invented zero")
	}
}
