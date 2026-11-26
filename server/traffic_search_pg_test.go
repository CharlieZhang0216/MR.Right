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

// ★ P1-3: 流量留痕需要真正的内容检索与筛选排序。
//
// 旧实现只有「最近 300 条 + 前端 host/url 子串过滤」。一个极限任务动辄上万条
// 请求, 用户想找「哪条响应里出现了 admin」时, 前端窗口里根本没有那条 ——
// 看起来「没有」, 实际是没查。这是诚实性问题, 不只是体验问题。
//
// 契约:
//   - q 检索 url + 请求体 + 响应体(服务端全量, 不受明细窗口限制);
//   - path 子串、status 精确码或 Nxx 桶、min_len/max_len 响应长度区间可组合;
//   - sort 白名单(ts|status|resp_len) + order(asc|desc), 非法值拒绝而非静默忽略;
//   - 聚合口径: total/denied 永远是任务全量; matched 是筛选命中数, 两者分开回传,
//     不得用窗口行数冒充命中数;
//   - 检索能力不可用时必须显式报错, 绝不静默返回空集。
func trafficSearchFixture(t *testing.T) (*Server, context.Context) {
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
		INSERT INTO tasks(id,title,status) VALUES('tr-task','synthetic','done')`); err != nil {
		t.Fatal(err)
	}
	// 6 条: 覆盖正文命中、路径命中、状态桶、长度区间、拦截。
	rows := []struct {
		host, method, path string
		code               int
		denied             bool
		req, resp          string
	}{
		{"t.test", "GET", "/api/users", 200, false, "", `{"role":"admin","id":1}`},
		{"t.test", "POST", "/api/login", 200, false, `{"username":"alice"}`, `{"token":"abc"}`},
		{"t.test", "GET", "/api/orders/9", 404, false, "", `not found`},
		{"t.test", "GET", "/api/health", 503, false, "", `upstream unavailable`},
		{"t.test", "GET", "/admin/panel", 302, false, "", ``},
		{"evil.test", "GET", "/outside", 0, true, "", ``},
	}
	for i, r := range rows {
		if _, err := db.Exec(ctx, `
			INSERT INTO traffic(id,task_id,host,method,url,status_code,denied,req_body,resp_body,duration_ms,source)
			VALUES($1,'tr-task',$2,$3,$4,$5,$6,$7,$8,$9,'egress')`,
			i+1, r.host, r.method, "http://"+r.host+r.path, r.code, r.denied, r.req, r.resp, (i+1)*10); err != nil {
			t.Fatal(err)
		}
	}
	return &Server{pool: db, sseHub: NewSSEHub()}, ctx
}

func queryTraffic(t *testing.T, s *Server, params map[string]string) (int, map[string]any) {
	t.Helper()
	v := url.Values{}
	for k, val := range params {
		v.Set(k, val)
	}
	req := httptest.NewRequest("GET", "/api/traffic?"+v.Encode(), nil)
	rec := httptest.NewRecorder()
	s.listTraffic(rec, req)
	var out map[string]any
	if rec.Code == 200 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
	}
	return rec.Code, out
}

func trafficPaths(t *testing.T, out map[string]any) []string {
	t.Helper()
	items, ok := out["items"].([]any)
	if !ok {
		t.Fatalf("items missing: %#v", out["items"])
	}
	var paths []string
	for _, it := range items {
		m := it.(map[string]any)
		u := m["url"].(string)
		parsed, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, parsed.Path)
	}
	return paths
}

// 响应体内容检索: 窗口外的记录也必须能查到。
func TestTrafficSearchFindsResponseBodyContent(t *testing.T) {
	s, _ := trafficSearchFixture(t)
	code, out := queryTraffic(t, s, map[string]string{"task_id": "tr-task", "q": "admin"})
	if code != 200 {
		t.Fatalf("content search must work, got %d", code)
	}
	paths := trafficPaths(t, out)
	// /api/users 的响应体含 admin; /admin/panel 的路径也含 admin。
	if len(paths) != 2 {
		t.Fatalf("q=admin must match body and path, got %v", paths)
	}
	if m, ok := out["matched"].(float64); !ok || int(m) != 2 {
		t.Errorf("matched must be the filter hit count, got %#v", out["matched"])
	}
	// 全量聚合不受筛选影响。
	if tot, ok := out["total"].(float64); !ok || int(tot) != 6 {
		t.Errorf("total must stay the full task count, got %#v", out["total"])
	}
}

// 请求体也要能检索(找「哪个请求提交了 alice」)。
func TestTrafficSearchFindsRequestBodyContent(t *testing.T) {
	s, _ := trafficSearchFixture(t)
	_, out := queryTraffic(t, s, map[string]string{"task_id": "tr-task", "q": "alice"})
	if paths := trafficPaths(t, out); len(paths) != 1 || paths[0] != "/api/login" {
		t.Fatalf("request body search failed: %v", paths)
	}
}

// 短词(不足 trigram 长度)也必须能查 —— 否则用户搜 "id" 得到空集会误判。
func TestTrafficSearchHandlesShortTerms(t *testing.T) {
	s, _ := trafficSearchFixture(t)
	code, out := queryTraffic(t, s, map[string]string{"task_id": "tr-task", "q": "id"})
	if code != 200 {
		t.Fatalf("short term must not error, got %d", code)
	}
	if len(trafficPaths(t, out)) == 0 {
		t.Fatal("short term must still match via substring fallback")
	}
}

// path / status 精确码 / Nxx 桶 / 长度区间可组合。
func TestTrafficSearchFiltersCompose(t *testing.T) {
	s, _ := trafficSearchFixture(t)
	for _, tc := range []struct {
		name   string
		params map[string]string
		want   []string
	}{
		{"path substring", map[string]string{"path": "/api/"}, []string{"/api/health", "/api/orders/9", "/api/login", "/api/users"}},
		{"exact status", map[string]string{"status": "404"}, []string{"/api/orders/9"}},
		{"status bucket", map[string]string{"status": "5xx"}, []string{"/api/health"}},
		{"min length", map[string]string{"min_len": "16"}, []string{"/api/health", "/api/users"}},
		{"max length", map[string]string{"max_len": "0"}, []string{"/outside", "/admin/panel"}},
		{"combined", map[string]string{"path": "/api/", "status": "2xx"}, []string{"/api/login", "/api/users"}},
	} {
		p := map[string]string{"task_id": "tr-task"}
		for k, v := range tc.params {
			p[k] = v
		}
		code, out := queryTraffic(t, s, p)
		if code != 200 {
			t.Errorf("%s: got %d", tc.name, code)
			continue
		}
		got := trafficPaths(t, out)
		if len(got) != len(tc.want) {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
			continue
		}
		set := map[string]bool{}
		for _, g := range got {
			set[g] = true
		}
		for _, w := range tc.want {
			if !set[w] {
				t.Errorf("%s: missing %s in %v", tc.name, w, got)
			}
		}
	}
}

// 排序白名单: 合法值生效, 非法值显式拒绝(不静默忽略, 否则用户以为排了)。
func TestTrafficSearchSortWhitelist(t *testing.T) {
	s, _ := trafficSearchFixture(t)
	code, out := queryTraffic(t, s, map[string]string{"task_id": "tr-task", "sort": "status", "order": "asc"})
	if code != 200 {
		t.Fatalf("valid sort must work, got %d", code)
	}
	items := out["items"].([]any)
	prev := -1
	for _, it := range items {
		c := int(it.(map[string]any)["status_code"].(float64))
		if c < prev {
			t.Fatalf("status asc not honoured: %v", trafficPaths(t, out))
		}
		prev = c
	}
	if _, out := queryTraffic(t, s, map[string]string{"task_id": "tr-task", "sort": "resp_len", "order": "desc"}); out == nil {
		t.Fatal("resp_len sort must be supported")
	}
	for _, bad := range []struct{ k, v string }{
		{"sort", "id; DROP TABLE traffic"},
		{"sort", "bogus"},
		{"order", "sideways"},
		{"status", "abc"},
		{"min_len", "-3"},
	} {
		code, _ := queryTraffic(t, s, map[string]string{"task_id": "tr-task", bad.k: bad.v})
		if code != 400 {
			t.Errorf("%s=%q must be rejected with 400, got %d", bad.k, bad.v, code)
		}
	}
}

// 明细行必须带响应长度, 否则长度筛选与排序在 UI 上无法解释。
func TestTrafficSearchExposesResponseLength(t *testing.T) {
	s, _ := trafficSearchFixture(t)
	_, out := queryTraffic(t, s, map[string]string{"task_id": "tr-task", "q": "admin", "sort": "resp_len", "order": "desc"})
	for _, it := range out["items"].([]any) {
		m := it.(map[string]any)
		if _, ok := m["resp_len"].(float64); !ok {
			t.Fatalf("resp_len missing on item: %#v", m)
		}
	}
}

// 检索不得跨任务串数据。
func TestTrafficSearchIsTaskScoped(t *testing.T) {
	s, ctx := trafficSearchFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO tasks(id,title,status) VALUES('tr-other','synthetic','done');
		INSERT INTO traffic(id,task_id,host,method,url,status_code,resp_body,source)
		VALUES(900,'tr-other','o.test','GET','http://o.test/api/users',200,'{"role":"admin"}','egress')`); err != nil {
		t.Fatal(err)
	}
	_, out := queryTraffic(t, s, map[string]string{"task_id": "tr-task", "q": "admin"})
	if m := int(out["matched"].(float64)); m != 2 {
		t.Fatalf("task-scoped search leaked other tasks: matched=%d", m)
	}
}

// 检索能力不可用必须显式报错, 不得静默返回空集(诚实性)。
func TestTrafficSearchFailsLoudlyWhenUnavailable(t *testing.T) {
	s, _ := trafficSearchFixture(t)
	s.trafficSearchBroken = true
	code, _ := queryTraffic(t, s, map[string]string{"task_id": "tr-task", "q": "admin"})
	if code == 200 {
		t.Fatal("unavailable content search must not silently return an empty result")
	}
	if code < 400 {
		t.Fatalf("expected an error status, got %d", code)
	}
	// 不带 q 的普通浏览不受影响。
	if code, _ := queryTraffic(t, s, map[string]string{"task_id": "tr-task"}); code != 200 {
		t.Fatalf("plain browsing must keep working, got %d", code)
	}
}

// 迁移必须可重复执行(启动时每次都会跑 schema)。
func TestTrafficSearchMigrationIsIdempotent(t *testing.T) {
	s, ctx := trafficSearchFixture(t)
	for i := 0; i < 2; i++ {
		if _, err := s.pool.Exec(ctx, schemaSQL); err != nil {
			t.Fatalf("re-applying schema #%d: %v", i, err)
		}
	}
	if code, _ := queryTraffic(t, s, map[string]string{"task_id": "tr-task", "q": "admin"}); code != 200 {
		t.Fatalf("search must still work after re-migration, got %d", code)
	}
}

var _ = fmt.Sprintf

// ★ 索引只加速, 不改变语义: 装/不装 pg_trgm 的检索结果必须一致。
// 否则「有索引时查得到、没索引时查不到」会把环境差异伪装成测试结论。
func TestTrafficSearchSemanticsIndependentOfTrigramIndex(t *testing.T) {
	s, ctx := trafficSearchFixture(t)
	_, withIdx := queryTraffic(t, s, map[string]string{"task_id": "tr-task", "q": "admin"})
	want := trafficPaths(t, withIdx)
	if _, err := s.pool.Exec(ctx, `
		DROP INDEX IF EXISTS traffic_resp_body_trgm_idx;
		DROP INDEX IF EXISTS traffic_req_body_trgm_idx;
		DROP INDEX IF EXISTS traffic_url_trgm_idx`); err != nil {
		t.Fatal(err)
	}
	_, noIdx := queryTraffic(t, s, map[string]string{"task_id": "tr-task", "q": "admin"})
	got := trafficPaths(t, noIdx)
	if len(got) != len(want) {
		t.Fatalf("index changed the result set: with=%v without=%v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index changed ordering: with=%v without=%v", want, got)
		}
	}
}

// 扩展不可用不得阻塞启动(schema 每次启动都重放)。
func TestTrafficSearchSchemaSurvivesWithoutTrigram(t *testing.T) {
	s, ctx := trafficSearchFixture(t)
	if _, err := s.pool.Exec(ctx, `DROP EXTENSION IF EXISTS pg_trgm CASCADE`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, schemaSQL); err != nil {
		t.Fatalf("schema must apply without pg_trgm: %v", err)
	}
}
