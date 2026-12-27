package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/apply"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
)

func TestAmbiguousStationListsAllSources(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	a := &app{env: Env{Stdout: &stdout, Stderr: &stderr}, json: true}
	a.stationIssue(workflow.StationIssue{
		Input: "alice", Ambiguous: true,
		Candidates: []wireless.Target{{
			MAC: wireless.MAC{2, 0, 0, 0, 0, 1}, Ambiguous: true,
			Sources: []wireless.Controller{{Host: "198.51.100.1"}, {Host: "198.51.100.2"}},
		}},
	})
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "0200-0000-0001@198.51.100.1/198.51.100.2") {
		t.Fatalf("out=%q diag=%q", stdout.String(), stderr.String())
	}
}

func TestReadTargets(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "stations")
	const mac = "0200-5e10-0001"
	valid := mac + "\n#" + strings.Repeat(" ", (1<<20)-len(mac)-2)
	for _, raw := range []string{valid, valid + "\n", valid + "\n0200-5e10-0002"} {
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		in, err := readTargets(file)
		if len(raw) > 1<<20 {
			if !errors.Is(err, ncli.ErrUsage) || len(in) > 0 {
				t.Fatal("accepted truncated input", in, err)
			}
		} else if err != nil || !slices.Equal(in, []string{mac}) {
			t.Fatal(in, err)
		}
	}
}

func TestStationOutcome(t *testing.T) {
	t.Parallel()
	storage := errors.New("storage failure")
	for _, tc := range []struct {
		status   apply.Status
		acked    int
		runErr   error
		indexErr error
		want     string
		cause    error
	}{
		{apply.StatusSatisfied, 0, nil, nil, "succeeded", nil},
		{apply.StatusVerified, 1, nil, nil, "succeeded", nil},
		{apply.StatusFailed, 0, nil, nil, "failed", errIncomplete},
		{apply.StatusUncertain, 1, nil, nil, "unconfirmed", errChangeUndecided},
		{apply.StatusVerified, 1, storage, nil, "unconfirmed", errChangeUndecided},
		{apply.StatusVerified, 1, nil, storage, "succeeded", errChangeUndecided},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		rep := bootstrap.AttemptReport{Finished: true, Outcomes: []ops.Outcome{{Record: apply.Record{Status: tc.status, Acked: tc.acked}}}}
		var diag bytes.Buffer
		a := &app{env: Env{Stderr: &diag}}
		var state string
		got := a.finishStationChange(ctx, rep, tc.runErr, func(ctx context.Context, status string) error {
			if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
				t.Fatal("missing independent persistence context")
			}
			state = status
			return tc.indexErr
		})
		if state != tc.want || !errors.Is(got, tc.cause) || tc.indexErr != nil && (!errors.Is(got, storage) || diag.Len() == 0) {
			t.Fatalf("%+v: %s %v", tc, state, got)
		}
	}
}

func TestStationFailedSaveRendering(t *testing.T) {
	t.Parallel()
	var stdout bytes.Buffer
	a := &app{env: Env{Stdout: &stdout}}
	rep := bootstrap.AttemptReport{Finished: true, Save: true, Outcomes: []ops.Outcome{{
		Record: apply.Record{Status: apply.StatusVerified, Acked: 3},
		Codes:  []failure.Code{failure.CodeUnconfirmed},
	}}}
	if err := a.renderAttempt("show", rep); err != nil || !strings.Contains(stdout.String(), msgStationUnconfirmed) {
		t.Fatalf("failed save rendered as a confirmed change: %q %v", stdout.String(), err)
	}
}

func TestStationPartialVerificationRendering(t *testing.T) {
	t.Parallel()
	for _, cause := range []error{context.Canceled, ops.ErrUnauthorized, context.DeadlineExceeded} {
		var out bytes.Buffer
		delivery := ncli.NewDelivery(&out, &bytes.Buffer{})
		a := &app{env: Env{Stdout: delivery.Output}, json: true}
		report := stationVerification{Execution: "one", Plan: "two", NotChecked: 2, Steps: []bootstrap.StationProof{{Step: "prior", Status: "verified"}}}
		err := a.renderVerification(report, false, cause)
		if !errors.Is(err, errChangeUndecided) || !errors.Is(err, cause) {
			t.Fatalf("missing unresolved status: %v", err)
		}
		code := term.ExitUndecided
		delivery.Finish(&code)
		var doc struct {
			Status string
			Result stationVerification
		}
		if json.Unmarshal(out.Bytes(), &doc) != nil || code != term.ExitUndecided || doc.Status != "needs_review" || doc.Result.NotChecked != 2 ||
			doc.Result.Stopped == "" || len(doc.Result.Steps) != 1 || doc.Result.Steps[0].Step != "prior" {
			t.Fatalf("partial evidence lost: %d %s", code, out.String())
		}
	}
}
