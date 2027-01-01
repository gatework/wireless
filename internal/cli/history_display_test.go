package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/trend"
)

func historyText(t *testing.T, render func(*app) error, want ...string) string {
	t.Helper()
	var out bytes.Buffer
	a := &app{env: Env{Stdout: &out}}
	if err := render(a); err != nil {
		t.Fatal(err)
	}
	for _, text := range want {
		if !strings.Contains(out.String(), text) {
			t.Fatalf("missing %q in %s", text, &out)
		}
	}
	if strings.ContainsAny(out.String(), "\x1b\u202e") {
		t.Fatalf("unescaped terminal control: %q", out.String())
	}
	return out.String()
}

func TestHistoryComparisonReportsOnlyVisibleRows(t *testing.T) {
	t.Parallel()
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	before := &inspect.Outcome{Status: "fail", Severity: "high", ObservedAt: at, ObservationID: "first-id"}
	page := inspect.Page[inspect.Transition]{
		Scope: inspect.Scope{Environment: "lab", Before: "first", After: "last", Devices: 2, AuthorizedOnly: true},
		Limit: 2, Total: 7, Offset: 2, NextOffset: 4,
		Rows: []inspect.Transition{
			{State: "resolved", Rule: "wireless.radio_busy", Before: before, After: &inspect.Outcome{Status: "pass", ObservedAt: at.Add(time.Minute), ObservationID: "last-id"},
				Object: inspect.ObjectRef{Kind: "radio", DeviceKey: "ac1", APKey: "ap1", RadioID: 1}},
			{State: "incomparable", Rule: "wireless.ap_echo_loss", Before: before, Reason: "hardware_changed",
				Object: inspect.ObjectRef{Kind: "ap", DeviceKey: "ac2", APKey: "ap2"}},
		},
	}
	historyText(t, func(a *app) error {
		return a.renderComparison(page)
	}, "first", "last", "本页", "已恢复 1", "不可比较 1", "硬件已变化", "wireless.radio_busy", "ac1", "ap1", "未观测", "--offset 4", "--limit 2")
	for _, after := range []*inspect.Outcome{nil, {Status: "incomplete"}, {Status: "pass", ObservedAt: at}, {Status: "pass", ObservedAt: at, ObservationID: "stale"}} {
		page.Rows[0].After = after
		historyText(t, func(a *app) error { return a.renderComparison(page) }, "已恢复 0", "不可比较 2")
	}
	page.Rows, page.Gaps, page.Total, page.Offset, page.NextOffset = nil, []string{"before_assessment_unavailable"}, 0, 0, 0
	historyText(t, func(a *app) error { return a.renderComparison(page) },
		"缺少基线", "wireless inspect assessment list")
	page.Gaps, page.Total, page.Offset = nil, 4, 8
	text := historyText(t, func(a *app) error { return a.renderComparison(page) }, "本页无记录", "--offset 0")
	if strings.Contains(text, "缺少基线") {
		t.Fatal("empty page was reported as a missing baseline")
	}
}

func TestHistoryAssessmentSourceAndPagination(t *testing.T) {
	t.Parallel()
	page := inspect.Page[inspect.Assessment]{
		Scope: inspect.Scope{Environment: "lab", Devices: 1, AuthorizedOnly: true},
		Total: 2, Limit: 1, NextOffset: 1, Rows: []inspect.Assessment{{CollectionID: "batch-2\x1b", Devices: 1, Outcomes: 1, LinkedOutcomes: 1}},
	}
	historyText(t, func(a *app) error { return a.renderAssessments(page) },
		"授权", "batch-2", "--offset 1 --limit 1 --environment lab", "wireless inspect risk compare")
	page.Total, page.NextOffset = 1, 0
	historyText(t, func(a *app) error { return a.renderAssessments(page) }, "缺少基线")
	page.Rows = nil
	page.Total = 0
	historyText(t, func(a *app) error { return a.renderAssessments(page) }, "没有已保存", "缺少基线")
	historyText(t, func(a *app) error {
		return a.renderSavedInspection(map[string]any{"issues": []map[string]any{{"code": "receipt_unverified"}}})
	}, "证据缺口", "回执未核验", "下一步")
}

func TestSavedPairNeedsFullIndependentRounds(t *testing.T) {
	t.Parallel()
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	first := inspect.Assessment{CollectionID: "first", Devices: 2, LinkedDevices: 2, LinkedScopeComplete: true, LinkedOutcomes: 2, FirstObservedAt: at, LastObservedAt: at.Add(time.Minute)}
	latest := inspect.Assessment{CollectionID: "latest", Devices: 2, LinkedDevices: 2, LinkedScopeComplete: true, LinkedOutcomes: 2, FirstObservedAt: at.Add(2 * time.Minute), LastObservedAt: at.Add(3 * time.Minute)}
	for _, tc := range []struct {
		name string
		edit func(*inspect.Assessment)
		want string
	}{
		{"ready", func(*inspect.Assessment) {}, ""},
		{"partial", func(v *inspect.Assessment) { v.Devices = 1 }, msgComparePartial},
		{"same count, different keys", func(v *inspect.Assessment) { v.LinkedScopeComplete = false }, msgComparePartial},
		{"reuse", func(v *inspect.Assessment) { v.LinkedOutcomes = 0 }, msgCompareUnlinked},
		{"overlap", func(v *inspect.Assessment) { v.FirstObservedAt = first.LastObservedAt }, msgCompareOverlap},
		{"backwards", func(v *inspect.Assessment) { v.FirstObservedAt = at.Add(-time.Minute) }, msgCompareOverlap},
	} {
		p := inspect.Page[inspect.Assessment]{Scope: inspect.Scope{Environment: "lab", Devices: 2}, Rows: []inspect.Assessment{latest, first}, Total: 2}
		tc.edit(&p.Rows[0])
		if got := pairGap(p); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
		text := historyText(t, func(a *app) error { return a.renderAssessments(p) }, "--environment lab")
		if strings.Contains(text, "--before first --after latest") != (tc.want == "") {
			t.Fatalf("%s: wrong pair suggestion %q", tc.name, text)
		}
	}
}

func TestHistoryPageKeepsDeviceAndRule(t *testing.T) {
	t.Parallel()
	p := inspect.Page[inspect.Transition]{
		Scope: inspect.Scope{Environment: "lab", Before: "B1", After: "B2", DeviceKey: "d1", Rule: "wireless.radio_busy"},
		Limit: 1, Total: 4, NextOffset: 1, Rows: []inspect.Transition{{State: "new", Rule: "wireless.radio_busy"}},
	}
	text := historyText(t, func(a *app) error {
		a.environment = "lab"
		a.controllers = []string{"id=ac1"}
		return a.renderComparison(p)
	}, "本页新增 1", "--before B1", "--after B2", "--offset 1")
	for _, flag := range []string{"--device-key d1", "--rule wireless.radio_busy", "--select", "id=ac1", "--environment lab"} {
		if strings.Count(text, flag) != 2 {
			t.Fatalf("paging or follow-up lost %q: %s", flag, text)
		}
	}
	if strings.Contains(text, "--live") {
		t.Fatal("follow-up requested live data")
	}
}

func TestHistoryTimelineSeparatesMissingAndAbsent(t *testing.T) {
	t.Parallel()
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	r := workflow.StationTimeline{MAC: wireless.MAC{2, 0, 0, 0, 0, 1}, Start: at, End: at.Add(time.Hour), Incomplete: true}
	historyText(t, func(a *app) error { return a.renderTimeline(r) }, "缺少完整终端采样", "无法判断")
	r.ClientSamples, r.Incomplete = 3, false
	historyText(t, func(a *app) error { return a.renderTimeline(r) }, "未见关联", "--include-absent")
	r.Incomplete = true
	r.Events = []workflow.StationEvent{
		{Kind: "association", Collection: "W1", Controller: "a", AP: "hall\u202e"},
		{Kind: "association", Collection: "W1", Controller: "b", AP: "hall", Replica: true},
		{Kind: "absent", Collection: "W2", Controller: "b"},
		{Kind: "gap", Gap: "incomplete_decode", Controller: "b"},
		{Kind: "association", Collection: "W3", Controller: "a", AP: "hall", Transition: roam.EventRoam},
	}
	historyText(t, func(a *app) error { return a.renderTimeline(r) },
		"W1", "主备", "副本 1", "漫游 1", "未见", "缺测 1", "解析不完整", "下一步")
}

func TestHistoryTrendDoesNotInventBaseline(t *testing.T) {
	t.Parallel()
	r := trend.Report{
		GroupBy: trend.BySSID, Total: 3, Incomplete: true, Current: trend.Coverage{ClientSamples: 2},
		Previous: trend.Coverage{Reasons: []string{"no_client_samples"}},
		Groups:   []trend.Group{{Name: "ops\x1b", Current: trend.Metrics{WeakPercent: new(12.5)}, Previous: trend.Metrics{Reasons: []string{"no_samples"}}}},
	}
	historyText(t, func(a *app) error { return a.renderTrend(r) }, "缺少基线", "12.5%", "1/3", "下一步")
	r.Previous = trend.Coverage{ClientSamples: 4}
	r.Groups[0].Previous = trend.Metrics{WeakPercent: new(10.5)}
	r.Groups[0].Change.Weak = new(2.0)
	historyText(t, func(a *app) error { return a.renderTrend(r) }, "可比 1", "10.5%", "+2.0", "百分点")
	r.Groups, r.Total = nil, 0
	text := historyText(t, func(a *app) error { return a.renderTrend(r) }, "没有可展示的分组", "终端采样 2 次")
	if strings.Contains(text, "无可用历史") {
		t.Fatalf("empty groups concealed available observations: %s", text)
	}
}

func TestHistoryRoamTrackSeparatesReassociationAndGaps(t *testing.T) {
	t.Parallel()
	tr := roam.Track{ReportedBy: "ac1", Sightings: 4, Span: time.Minute, HasGaps: true, Insufficient: true,
		Events: []roam.Event{{Kind: roam.EventReassoc}, {Kind: roam.EventInterAC}}}
	historyText(t, func(a *app) error { return a.renderRoamTrack(tr) },
		"ac1", "跨 AC 漫游 1", "重关联 1", "缺测", "采样不足", "下一步")
}
