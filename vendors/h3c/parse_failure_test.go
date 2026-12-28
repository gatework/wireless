package h3c

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/parse"
)

func TestParseFailure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		cause error
		want  failure.Code
	}{
		{context.DeadlineExceeded, failure.CodeTimeout},
		{context.Canceled, failure.CodeCancelled},
		{parse.ErrLimit, failure.CodeLimit},
		{errors.New("private"), failure.CodeInvalid},
	} {
		r := newReply(capture.Output{})
		r.inputError(tc.cause)
		if got := r.sc.Issues(); len(got) != 1 || got[0].Code != string(tc.want) {
			t.Errorf("%v: issues %v, want %s", tc.cause, got, tc.want)
		}
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer cancel()
	r := newReply(capture.Output{Raw: "private"})
	if got := r.body(ctx); len(got) != 0 {
		t.Fatal("returned data after deadline")
	}
	if got := r.sc.Issues(); len(got) != 1 || got[0].Code != string(failure.CodeTimeout) {
		t.Fatalf("deadline: %v", got)
	}
}
