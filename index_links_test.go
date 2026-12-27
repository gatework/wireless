package wireless_test

import (
	"reflect"
	"testing"

	"github.com/gatework/wireless"
)

func TestClientLinksMatchOneSweep(t *testing.T) {
	t.Parallel()
	s := fleet().Snapshots()
	s[1].Controller.Host = s[0].Controller.Host
	ix := wireless.NewIndex(s...)
	if got := ix.ClientLinks(fleet().Snapshots()[0]); len(got) != 0 {
		t.Fatal("returned links for another sweep of the same host")
	}
	var links []wireless.ClientView
	for _, snap := range s {
		part := ix.ClientLinks(snap)
		if len(part) != len(snap.Clients.Facts) {
			t.Fatal("links crossed snapshot boundaries")
		}
		links = append(links, part...)
	}
	i := 0
	for full := range ix.Clients() {
		full.Chain = wireless.AuthChain{}
		full.Blocked, full.Conflicts, full.Elsewhere = nil, nil, nil
		if !reflect.DeepEqual(links[i], full) {
			t.Fatalf("link evidence differs at %d", i)
		}
		i++
	}
	links[0].Sessions[0] = nil
	if _, ok := ix.ClientLinks(s[0])[0].Session(); !ok {
		t.Fatal("session slice aliased the index")
	}
}
