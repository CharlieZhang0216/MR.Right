package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"
)

// ★ P2-8: 活动流的服务端筛选/检索/翻页。
//
// 旧实现只回「id > after 的前 500 条」, 前端在这 500 条里做 kind 过滤。
// 一个极限任务动辄上万条事件, 窗口外的记录根本不存在 —— 用户搜不到会
// 误判「worker 没执行过这条命令」。这是诚实性问题, 与 P1-3 流量检索同理。
//
// 契约:
//   - q 检索 payload 全文(服务端全量, 不受窗口限制);
//   - kind 精确筛选, 未知 kind 不吞(字符集校验而非封闭枚举);
//   - since/until RFC3339 时间窗; before 向旧翻页, after 增量追帧;
//   - 聚合口径: total 永远是任务全量; matched 是内容筛选命中数(不含翻页
//     边界), 翻页时 matched 不得变小;
//   - 非法参数显式 400, 不静默忽略。

func activityFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	if os.Getenv("MRR_AUTH_TEST_PG_DSN") == "" {
		t.Skip("requires an independent disposable PostgreSQL")
	}
	db, _ := newAuthTestPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	if _, err := db.Exec(ctx, schemaSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO tasks(id,title,status) VALUES('ac-task','synthetic','done'),('ac-other','other','done')`); err != nil {
		t.Fatal(err)
	}
	// 12 条, 跨两天。id=1 的 payload 含 sqlmap 但落在默认窗口(limit=5)之外 ——
	// 服务端检索必须能找到它, 这是本组测试的核心诚实性断言。
	base := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
	rows := []struct {
		kind    string
		payload string
		offset  time.Duration
	}{
		{"tool_call", `{"command":"sqlmap -u http://t.test/api?id=1","thought":"sqli probe"}`, 0},
		{"observation", `{"exit_code":0,"output":"parameter id is vulnerable"}`, time.Minute},
		{"system", `{"msg":"worker started","objective":"probe orders"}`, 2 * time.Minute},
		{"plan", `{"reasoning":"enumerate modules","intents":[{"objective":"o","target":"t.test"}]}`, 3 * time.Minute},
		{"writeback", `{"findings":1,"assets":2}`, 4 * time.Minute},
		{"system", `{"msg":"worker finished","summary":"done"}`, 5 * time.Minute},
		{"tool_call", `{"command":"curl http://t.test/admin","thought":"authz"}`, 24 * time.Hour},
		{"observation", `{"exit_code":0,"output":"200 OK admin panel"}`, 24*time.Hour + time.Minute},
		{"approval_wait", `{"command":"rm -rf /data","rule":"hard destruction"}`, 24*time.Hour + 2*time.Minute},
		{"future_kind", `{"msg":"backend added a new event kind"}`, 24*time.Hour + 3*time.Minute},
		{"finish", `{"status":"done","summary":"1 finding"}`, 24*time.Hour + 4*time.Minute},
		{"system", `{"msg":"task done"}`, 24*time.Hour + 5*time.Minute},
	}
	for i, r := range rows {
		if _, err := db.Exec(ctx, `
			INSERT INTO activity(id,task_id,intent_id,kind,payload,created_at)
			VALUES($1,'ac-task','i1',$2,$3::jsonb,$4)`,
			i+1, r.kind, r.payload, base.Add(r.offset)); err != nil {
			t.Fatal(err)
		}
	}
	// 别的任务里也有 sqlmap —— 检索不得跨任务泄漏。
	if _, err := db.Exec(ctx, `
		INSERT INTO activity(id,task_id,kind,payload,created_at)
		VALUES(100,'ac-other','tool_call','{"command":"sqlmap -u http://other.test"}',now())`); err != nil {
		t.Fatal(err)
	}
	return &Server{pool: db, sseHub: NewSSEHub()}, ctx
}

func queryActivity(t *testing.T, s *Server, taskID string, params map[string]string) (int, map[string]any) {
	t.Helper()
	v := url.Values{}
	for k, val := range params {
		v.Set(k, val)
	}
	req := httptest.NewRequest("GET", "/api/tasks/"+taskID+"/activity?"+v.Encode(), nil)
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.taskActivity(rec, req)
	var out map[string]any
	if rec.Code == 200 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
	}
	return rec.Code, out
}

func activityIDs(t *testing.T, out map[string]any) []int {
	t.Helper()
	items, ok := out["items"].([]any)
	if !ok {
		t.Fatalf("items missing: %#v", out["items"])
	}
	var ids []int
	for _, it := range items {
		ids = append(ids, int(it.(map[string]any)["id"].(float64)))
	}
	return ids
}

// 默认窗口取最近 N 条且时间升序; total/matched/has_more 口径分开。
func TestActivityDefaultWindowIsNewestAscending(t *testing.T) {
	s, _ := activityFixture(t)
	code, out := queryActivity(t, s, "ac-task", map[string]string{"limit": "5"})
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	ids := activityIDs(t, out)
	if fmt.Sprint(ids) != "[8 9 10 11 12]" {
		t.Fatalf("default window must be the newest 5 in ascending order, got %v", ids)
	}
	if total := int(out["total"].(float64)); total != 12 {
		t.Fatalf("total must be the full task count, got %d", total)
	}
	if matched := int(out["matched"].(float64)); matched != 12 {
		t.Fatalf("unfiltered matched must equal total, got %d", matched)
	}
	if more, _ := out["has_more"].(bool); !more {
		t.Fatal("has_more must be true when older events exist outside the window")
	}
	if oldest := int(out["oldest_id"].(float64)); oldest != 8 {
		t.Fatalf("oldest_id must anchor the next page, got %d", oldest)
	}
}

// 核心诚实性: 窗口外的事件必须能被检索到, 且不得跨任务泄漏。
func TestActivitySearchFindsEventsOutsideTheWindow(t *testing.T) {
	s, _ := activityFixture(t)
	code, out := queryActivity(t, s, "ac-task", map[string]string{"q": "sqlmap", "limit": "5"})
	if code != 200 {
		t.Fatalf("content search must work, got %d", code)
	}
	ids := activityIDs(t, out)
	if fmt.Sprint(ids) != "[1]" {
		t.Fatalf("q=sqlmap must find the out-of-window event id=1 (and not leak other tasks), got %v", ids)
	}
	if matched := int(out["matched"].(float64)); matched != 1 {
		t.Fatalf("matched must be the filter hit count, got %d", matched)
	}
	if total := int(out["total"].(float64)); total != 12 {
		t.Fatalf("total must stay the full task count, got %d", total)
	}
	if more, _ := out["has_more"].(bool); more {
		t.Fatal("no older hits exist; has_more must be false")
	}
}

// kind 筛选 + 未知 kind 不吞。
func TestActivityKindFilterKeepsUnknownKinds(t *testing.T) {
	s, _ := activityFixture(t)
	code, out := queryActivity(t, s, "ac-task", map[string]string{"kind": "tool_call"})
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	if ids := activityIDs(t, out); fmt.Sprint(ids) != "[1 7]" {
		t.Fatalf("kind=tool_call must match ids 1,7 got %v", ids)
	}
	if matched := int(out["matched"].(float64)); matched != 2 {
		t.Fatalf("matched must be 2, got %d", matched)
	}
	// runner/后端新增的 kind 必须可筛可见, 不因白名单被吞
	code, out = queryActivity(t, s, "ac-task", map[string]string{"kind": "future_kind"})
	if code != 200 {
		t.Fatalf("unknown kinds must be queryable, got %d", code)
	}
	if ids := activityIDs(t, out); fmt.Sprint(ids) != "[10]" {
		t.Fatalf("future_kind must surface, got %v", ids)
	}
}

// before 向旧翻页: matched 不随翻页变小, 页间不重不漏。
func TestActivityBackwardPagingKeepsMatchedStable(t *testing.T) {
	s, _ := activityFixture(t)
	_, page1 := queryActivity(t, s, "ac-task", map[string]string{"kind": "system", "limit": "2"})
	ids1 := activityIDs(t, page1)
	if fmt.Sprint(ids1) != "[6 12]" {
		t.Fatalf("newest 2 system events must be 6,12 got %v", ids1)
	}
	m1 := int(page1["matched"].(float64))
	if m1 != 3 {
		t.Fatalf("matched must count all 3 system events, got %d", m1)
	}
	if more, _ := page1["has_more"].(bool); !more {
		t.Fatal("older system event id=3 exists; has_more must be true")
	}
	_, page2 := queryActivity(t, s, "ac-task", map[string]string{
		"kind": "system", "limit": "2", "before": fmt.Sprint(page1["oldest_id"]),
	})
	ids2 := activityIDs(t, page2)
	if fmt.Sprint(ids2) != "[3]" {
		t.Fatalf("second page must contain the remaining older hit, got %v", ids2)
	}
	if m2 := int(page2["matched"].(float64)); m2 != m1 {
		t.Fatalf("matched must not shrink while paging: %d -> %d", m1, m2)
	}
	if more, _ := page2["has_more"].(bool); more {
		t.Fatal("no older hits remain; has_more must be false")
	}
}

// after 增量追帧: 从水位向后取, 升序, 不含水位本身。
func TestActivityAfterWatermarkIsIncremental(t *testing.T) {
	s, _ := activityFixture(t)
	code, out := queryActivity(t, s, "ac-task", map[string]string{"after": "10"})
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	if ids := activityIDs(t, out); fmt.Sprint(ids) != "[11 12]" {
		t.Fatalf("after=10 must return only newer events, got %v", ids)
	}
}

// since/until 时间窗按天切分。
func TestActivityTimeWindowSplitsDays(t *testing.T) {
	s, _ := activityFixture(t)
	code, out := queryActivity(t, s, "ac-task", map[string]string{
		"since": "2026-11-26T00:00:00Z", "until": "2026-11-27T00:00:00Z",
	})
	if code != 200 {
		t.Fatalf("got %d", code)
	}
	if ids := activityIDs(t, out); fmt.Sprint(ids) != "[7 8 9 10 11 12]" {
		t.Fatalf("day-2 window must contain ids 7..12, got %v", ids)
	}
	if matched := int(out["matched"].(float64)); matched != 6 {
		t.Fatalf("matched must be 6, got %d", matched)
	}
	// 组合: 时间窗 + kind
	_, out = queryActivity(t, s, "ac-task", map[string]string{
		"since": "2026-11-26T00:00:00Z", "kind": "observation",
	})
	if ids := activityIDs(t, out); fmt.Sprint(ids) != "[8]" {
		t.Fatalf("combined filters must intersect, got %v", ids)
	}
}

// 非法参数一律 400, 不静默忽略。
func TestActivityRejectsBadParams(t *testing.T) {
	s, _ := activityFixture(t)
	for _, p := range []map[string]string{
		{"limit": "0"}, {"limit": "-3"}, {"limit": "abc"},
		{"after": "-1"}, {"before": "x"},
		{"after": "5", "before": "5"},
		{"kind": "tool call"}, {"kind": "a'; DROP TABLE activity;--"},
		{"since": "yesterday"}, {"until": "2026/11/26"},
		{"since": "2026-11-27T00:00:00Z", "until": "2026-11-26T00:00:00Z"},
	} {
		code, _ := queryActivity(t, s, "ac-task", p)
		if code != 400 {
			t.Fatalf("params %v must be rejected with 400, got %d", p, code)
		}
	}
}

// 纯函数级校验(无 PG 依赖): 字符集校验放行未知 kind、拒绝注入面。
func TestParseActivityFilterKindCharset(t *testing.T) {
	get := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	for _, ok := range []string{"plan", "future_kind", "v2-step", "A1"} {
		if _, err := parseActivityFilter(get(map[string]string{"kind": ok})); err != nil {
			t.Fatalf("kind %q must be accepted: %v", ok, err)
		}
	}
	for _, bad := range []string{"a b", "a'b", "a%b", "a\"b", ""} {
		if bad == "" {
			continue // 空 = 未筛, 合法
		}
		if _, err := parseActivityFilter(get(map[string]string{"kind": bad})); err == nil {
			t.Fatalf("kind %q must be rejected", bad)
		}
	}
}
