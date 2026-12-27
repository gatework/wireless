package inspect

import (
	"errors"
	"testing"
)

func TestQueryRejectsUnusedFilters(t *testing.T) {
	r := new(Reader)
	if _, err := r.Controllers(t.Context(), Query{CollectionID: "never-existed", Target: "192.0.2.77"}); !errors.Is(err, ErrQuery) {
		t.Fatal(err)
	}
	if _, err := r.Associations(t.Context(), Query{CollectionID: "stations", Target: "192.0.2.10", APKey: "other", RadioID: 99}); !errors.Is(err, ErrQuery) {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		q    Query
	}{
		{"other", Query{CollectionID: "a"}}, {"controller.get", Query{CollectionID: "a"}},
		{"ap.get", Query{CollectionID: "a", DeviceKey: "d"}},
		{"client.diagnose", Query{CollectionID: "a", Target: "192.0.2.1/24"}},
		{"radio.list", Query{CollectionID: "a", RadioID: -1}},
		{"controller.list", Query{Limit: 101}}, {"assessment.list", Query{Offset: -1}},
		{"risk.compare", Query{Before: "a", After: "a"}},
		{"risk.list", Query{CollectionID: "a", Rule: "unknown"}},
		{"risk.list", Query{CollectionID: "a", Severity: "bogus"}},
		{"bss.list", Query{CollectionID: "../a"}},
	} {
		if err := ValidateQuery(tc.name, tc.q); !errors.Is(err, ErrQuery) {
			t.Errorf("%s %v: %v", tc.name, tc.q, err)
		}
	}
}
