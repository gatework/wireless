package wireless_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/gatework/wireless"
)

func ExampleNewRadio() {
	r := wireless.NewRadio(1)
	r.Up, r.StateUnknown = true, false
	fmt.Println(r.Measured())
	r.Usage, r.UsageUnknown = 0, false
	fmt.Println(r.Measured(), r.Usage)
	// Output:
	// false
	// true 0
}

func TestNewRadioPreservesUnknownAndMeasuredZero(t *testing.T) {
	t.Parallel()
	r := wireless.NewRadio(1)
	if !r.StateUnknown || !r.UsageUnknown || r.ID != 1 || r.Measured() {
		t.Fatal("inventory record supplied an observation")
	}
	r.Up, r.StateUnknown = true, false
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var got wireless.Radio
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.Up || got.StateUnknown || !got.UsageUnknown || got.Measured() {
		t.Fatal("unreported usage became a measured zero")
	}
	// A pre-flag JSON observation explicitly carrying zero still means zero.
	var previous wireless.Radio
	if err := json.Unmarshal([]byte("{\"id\":1,\"up\":true,\"usage_percent\":0}"), &previous); err != nil {
		t.Fatal(err)
	}
	if !previous.Measured() || previous.Usage != 0 {
		t.Fatal("legacy measured zero lost")
	}
}
