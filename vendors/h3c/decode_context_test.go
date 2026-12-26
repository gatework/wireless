package h3c_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/gatework/wireless/vendors/h3c"
)

func TestVendorDecodeContext(t *testing.T) {
	t.Parallel()
	v := h3c.New(h3c.Options{})
	c := fixtures2(t, true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	got, err := v.DecodeContext(ctx, c)
	if err != nil || !reflect.DeepEqual(got, v.Decode(c)) {
		t.Fatalf("unexpected DecodeContext result: %v", err)
	}
	cancel()
	got, err = v.DecodeContext(ctx, c)
	if got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("snapshot present = %v, err = %v", got != nil, err)
	}
}
