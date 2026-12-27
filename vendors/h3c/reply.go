package h3c

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/parse"
)

// reply ties every issue to its command and raw digest. A partial transport
// may still contain useful rows, but cannot establish absence.
type reply struct {
	output   capture.Output
	source   evidence.SourceRef
	sc       *parse.Scanner
	rejected bool
}

func newReply(o capture.Output) *reply {
	ref := o.Ref("")
	r := &reply{output: o, source: ref, sc: parse.NewScanner(ref)}
	if o.OK() {
		return r
	}
	if !o.Failure.Valid() {
		r.sc.Fail("invalid_failure")
		return r
	}
	interrupted := []failure.Code{failure.CodeTimeout, failure.CodeClosed, failure.CodeIncomplete, failure.CodeLimit, failure.CodeCancelled}
	if slices.Contains(interrupted, o.Failure) {
		r.sc.Issue(string(o.Failure), 0)
	} else {
		r.sc.Fail(string(o.Failure))
	}
	return r
}

func (r *reply) inputError(err error) {
	if errors.Is(err, parse.ErrLimit) {
		r.sc.Fail("input_limit")
		return
	}
	r.sc.Fail(string(failure.CodeCancelled))
}

// parse.New checks cancellation while indexing the raw text. Keep checking
// during record conversion, which can take longer than building the index.
func (r *reply) cancelled(ctx context.Context) bool {
	if ctx.Err() == nil {
		return false
	}
	if r.sc.Status(true) != evidence.StatusFailed {
		r.sc.Fail(string(failure.CodeCancelled))
	}
	return true
}

// body accepts bare exported tables and echo/prompt framed replies. When
// the command echo is present a missing closing prompt means truncation.
func (r *reply) body(ctx context.Context) []parse.Line {
	if r.sc.Status(true) == evidence.StatusFailed || r.cancelled(ctx) {
		return nil
	}
	o := r.output
	// Let the Comware grammar identify the prompt. An arbitrary Prompt in
	// an imported capture must not cause Body to strip an error or a row.
	o.Prompt = ""
	prompts := 0
	lines, err := o.Body(ctx, func(line string) bool {
		if !promptLine.MatchString(line) {
			return false
		}
		prompts++
		return true
	})
	if err != nil {
		r.inputError(err)
		return nil
	}
	if !utf8.ValidString(o.Raw) {
		r.sc.Fail("invalid_encoding")
		return nil
	}
	first, _, _ := strings.Cut(o.Raw, "\n")
	echo := o.Command != "" && strings.TrimSpace(strings.ReplaceAll(first, "\x00", "")) == o.Command
	if prompts > 1 || len(lines) == 0 && (!echo || prompts != 1) {
		r.sc.Fail("invalid_frame")
		return nil
	}
	if echo && prompts == 0 {
		r.sc.Issue("truncated", 0)
	}
	for i, l := range lines {
		if r.cancelled(ctx) {
			return nil
		}
		line := strings.TrimSpace(l.Text)
		switch {
		case rejected(line):
			r.reject(l.Number)
			return nil
		case paged(line):
			r.sc.Issue("paged", l.Number)
			return lines[:i]
		case promptLine.MatchString(line), strings.HasPrefix(line, "display "):
			r.sc.Fail("mixed_response")
			return nil
		}
	}
	return lines
}

func (r *reply) reject(line int) {
	r.rejected = true
	r.sc.Issue(string(failure.CodeRejected), line)
}

func rejected(line string) bool {
	return strings.HasPrefix(line, "%") ||
		len(line) >= 6 && strings.EqualFold(line[:5], "Error") && strings.HasPrefix(strings.TrimSpace(line[5:]), ":")
}

func paged(line string) bool {
	return strings.ContainsAny(line, "\b\x1b") || strings.EqualFold(strings.Trim(line, "- "), "more")
}

// observe keeps partial facts separate from outright failures. Never let
// an invalid observation become a usable empty result.
func observe[T any](dim evidence.Dimension, r *reply, facts []T) evidence.Observation[T] {
	status := r.sc.Status(r.output.OK())
	issues := r.sc.Issues()
	switch {
	case r.rejected || status == evidence.StatusFailed || !r.output.OK() && len(facts) == 0:
		status, facts = evidence.StatusFailed, nil
	case r.output.OK() && !slices.ContainsFunc(issues, blocksTable):
		status = evidence.StatusComplete
	}
	obs, err := evidence.NewObservation(dim, status, r.output.RecordedAt, facts, issues, []evidence.SourceRef{r.source})
	if err != nil {
		return evidence.Failed[T](dim, "invalid_observation", r.source)
	}
	return obs
}

// Invalid address fields carry their own state and cannot establish either
// an address or its absence. They do not invalidate other clients or fields.
func blocksTable(issue evidence.Issue) bool {
	switch issue.Code {
	case codeCountDrift, "invalid_ipv4", "invalid_ipv6", "duplicate_ipv4", "duplicate_ipv6":
		return false
	}
	return true
}

const (
	codeCountDrift    = "count_drift"
	codeCountMismatch = "count_mismatch"
)

// total represents one optional table summary. Malformed or conflicting
// summaries are different from a table with no summary.
type total struct {
	line  int
	count int
}

func (t *total) read(sc *parse.Scanner, line int, value string) {
	if t.line != 0 {
		sc.Issue("duplicate_count", line)
		return
	}
	t.line = line
	n, ok := parseCount(value)
	if !ok {
		t.count = -1
		sc.Issue("invalid_count", line)
		return
	}
	t.count = n
}

func parseCount(value string) (int, bool) {
	value = strings.TrimSpace(value)
	if value == "" || value[0] < '0' || value[0] > '9' {
		return 0, false
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return 0, false
	}
	return n, true
}

// Allow small changes during a listing (two rows or 0.5%). A zero/nonzero
// contradiction cannot establish that a station or a table is absent.
func (t *total) check(sc *parse.Scanner, observed int) {
	if t.line == 0 || t.count < 0 || t.count == observed {
		return
	}
	code := codeCountMismatch
	diff := max(t.count-observed, observed-t.count)
	if t.count > 0 && observed > 0 && diff <= max(2, t.count/200) {
		code = codeCountDrift
	}
	sc.Issue(code, t.line, evidence.Field{Key: "expected", Value: strconv.Itoa(t.count)},
		evidence.Field{Key: "observed", Value: strconv.Itoa(observed)})
}
