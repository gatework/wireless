package roam_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/roam"
)

func TestNeighbourhoodMatchesPointLookup(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	p.AreaPattern = `^(\d+F)|^Zone-(\w+)`
	for _, tc := range []struct {
		name  string
		group string
		other wireless.AccessPoint
		count int
		basis string
		known bool
	}{
		{"6FA", "G", wireless.AccessPoint{Name: "6FB", Group: "B", State: wireless.APRun}, 1, roam.BasisArea, true},
		{"6FA", "G", wireless.AccessPoint{Name: "7FB", Group: "G", State: wireless.APRun}, 0, roam.BasisArea, true},
		{"Zone-A", "", wireless.AccessPoint{Name: "Zone-A-2", State: wireless.APRun}, 1, roam.BasisArea, true},
		{"6FA", "G", wireless.AccessPoint{Name: "B", Group: "G", State: wireless.APRun}, 0, roam.BasisArea, false},
		{"A", "G", wireless.AccessPoint{Name: "B", Group: "G", State: wireless.APRun}, 1, roam.BasisGroup, true},
		{"A", "G", wireless.AccessPoint{Name: "B", Group: "G"}, 0, roam.BasisGroup, false},
		{"A", "G", wireless.AccessPoint{Name: "B", State: wireless.APRun}, 0, roam.BasisGroup, false},
		{"A", "G", wireless.AccessPoint{Name: "B", State: wireless.APIdle}, 0, roam.BasisGroup, true},
		{"A", "", wireless.AccessPoint{Name: "B", State: wireless.APRun}, 0, "", false},
	} {
		s := wireless.NewSnapshot(wireless.Controller{Host: "test"}, time.Now())
		s.AccessPoints.Status = evidence.StatusComplete
		s.AccessPoints.Facts = []wireless.AccessPoint{{Name: tc.name, Group: tc.group, State: wireless.APRun}, tc.other}
		ap := &s.AccessPoints.Facts[0]
		n := p.Neighbourhood(s)
		count, basis, known := n.Alternatives(ap)
		c, b, k := p.Alternatives(s, ap)
		if count != tc.count || basis != tc.basis || known != tc.known || count != c || basis != b || known != k {
			t.Fatalf("%+v: indexed (%d,%s,%t) direct (%d,%s,%t)", tc, count, basis, known, c, b, k)
		}
		v := wireless.ClientView{Controller: s.Controller, AP: ap, Client: &wireless.Client{APName: tc.name, RSSI: 16, Online: time.Hour}}
		if !reflect.DeepEqual(n.Sticky(&v), p.Sticky(wireless.NewIndex(s), &v)) {
			t.Fatalf("%+v: inconsistent sticky verdict", tc)
		}
		s.AccessPoints.Status = evidence.StatusPartial
		if _, _, ok := p.Neighbourhood(s).Alternatives(ap); ok {
			t.Fatal("partial inventory proved absence")
		}
	}
}

func TestNeighbourhoodRejectsAmbiguousInventory(t *testing.T) {
	t.Parallel()
	p := roam.DefaultParams()
	s := wireless.NewSnapshot(wireless.Controller{Host: "test"}, time.Now())
	s.AccessPoints.Status = evidence.StatusComplete
	ap := wireless.AccessPoint{Name: "A", Group: "lab", State: wireless.APRun}
	s.AccessPoints.Facts = []wireless.AccessPoint{ap, ap}
	v := wireless.ClientView{AP: &ap, Client: &wireless.Client{APName: ap.Name, RSSI: 15, Online: time.Hour}, Config: &wireless.Configuration{}}
	for _, snap := range []*wireless.Snapshot{nil, s} {
		nearby := p.Neighbourhood(snap)
		if _, _, known := nearby.Alternatives(&ap); known {
			t.Fatal("unknown or repeated AP counted as a neighbour")
		}
		if st := nearby.Sticky(&v); st.Suspected || len(st.Reasons) > 0 {
			t.Fatal("missing inventory proved a sticky client or a coverage hole")
		}
	}
}
