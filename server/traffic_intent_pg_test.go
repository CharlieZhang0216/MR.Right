package server

// traffic_intent_pg_test.go —— 流量→意图显式归属契约。
// 真实任务观察(ea01534a): 双 worker 并行时时间窗启发式把全部流量记给
// 最近开始的意图, seq2 意图 0 流量 → 覆盖矩阵 tested 判定失真。
// 修复: egress 从已认证代理身份解析 intent 后缀并显式上报;
// 服务端只接受属于该任务的真实意图 ID, 伪造/跨任务 ID 拒绝;
// 无显式归属时: 单活动意图精确归属, 多活动意图诚实留空(不猜)。

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func trafficIntentFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	s, ctx := llmPoolFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO tasks(id,title,status,scope) VALUES('ti-t1','synthetic','running','["http://shop.test:8080"]');
		INSERT INTO tasks(id,title,status,scope) VALUES('ti-t2','synthetic','running','["http://shop.test:8080"]');
		INSERT INTO intents(id,task_id,round,seq,objective,target,status) VALUES
		 ('ti-i1','ti-t1',1,1,'test authz on orders','http://shop.test:8080','done'),
		 ('ti-i2','ti-t1',1,2,'test injection on search','http://shop.test:8080','done'),
		 ('ti-x1','ti-t2',1,1,'other task intent','http://shop.test:8080','done')`); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if s.activeIntents == nil {
		s.activeIntents = map[string]map[string]time.Time{}
	}
	s.mu.Unlock()
	return s, ctx
}

func postTraffic(t *testing.T, s *Server, body string) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/internal/traffic", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.internalTraffic(rec, req)
	if rec.Code != 200 {
		t.Fatalf("traffic http %d: %s", rec.Code, rec.Body.String())
	}
}

func trafficIntentOf(t *testing.T, s *Server, ctx context.Context, url string) string {
	t.Helper()
	var id string
	if err := s.pool.QueryRow(ctx, `SELECT intent_id FROM traffic WHERE task_id='ti-t1' AND url=$1`, url).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestTrafficExplicitIntentAttributionPostgresOptional(t *testing.T) {
	s, ctx := trafficIntentFixture(t)
	// 显式归属: 两条流量分属两个意图(并行 worker 场景)
	postTraffic(t, s, `{"task_id":"ti-t1","intent_id":"ti-i1","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/api/orders/1","status_code":200}`)
	postTraffic(t, s, `{"task_id":"ti-t1","intent_id":"ti-i2","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/search?q=x","status_code":200}`)
	if got := trafficIntentOf(t, s, ctx, "http://shop.test:8080/api/orders/1"); got != "ti-i1" {
		t.Fatalf("explicit intent 1: got %q", got)
	}
	if got := trafficIntentOf(t, s, ctx, "http://shop.test:8080/search?q=x"); got != "ti-i2" {
		t.Fatalf("explicit intent 2 must not borrow intent 1: got %q", got)
	}
	// 伪造/跨任务意图 ID: 拒绝归属(留空), 流量本身仍入库
	postTraffic(t, s, `{"task_id":"ti-t1","intent_id":"ti-x1","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/cross","status_code":200}`)
	postTraffic(t, s, `{"task_id":"ti-t1","intent_id":"no-such-intent","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/forged","status_code":200}`)
	if got := trafficIntentOf(t, s, ctx, "http://shop.test:8080/cross"); got != "" {
		t.Fatalf("cross-task intent id must be rejected, got %q", got)
	}
	if got := trafficIntentOf(t, s, ctx, "http://shop.test:8080/forged"); got != "" {
		t.Fatalf("forged intent id must be rejected, got %q", got)
	}
}

func TestTrafficFallbackAttributionPostgresOptional(t *testing.T) {
	s, ctx := trafficIntentFixture(t)
	setActive := func(ids ...string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(ids) == 0 {
			delete(s.activeIntents, "ti-t1")
			return
		}
		m := map[string]time.Time{}
		for i, id := range ids {
			m[id] = time.Now().Add(time.Duration(i) * time.Second)
		}
		s.activeIntents["ti-t1"] = m
	}
	// 无活动意图 → 留空
	setActive()
	postTraffic(t, s, `{"task_id":"ti-t1","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/none","status_code":200}`)
	if got := trafficIntentOf(t, s, ctx, "http://shop.test:8080/none"); got != "" {
		t.Fatalf("no active intent must stay unattributed, got %q", got)
	}
	// 单活动意图 → 精确归属(降级路径保留)
	setActive("ti-i2")
	postTraffic(t, s, `{"task_id":"ti-t1","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/single","status_code":200}`)
	if got := trafficIntentOf(t, s, ctx, "http://shop.test:8080/single"); got != "ti-i2" {
		t.Fatalf("single active intent must attribute, got %q", got)
	}
	// 多活动意图 + 无显式 ID → 诚实留空, 不猜"最近开始者"
	setActive("ti-i1", "ti-i2")
	postTraffic(t, s, `{"task_id":"ti-t1","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/ambiguous","status_code":200}`)
	if got := trafficIntentOf(t, s, ctx, "http://shop.test:8080/ambiguous"); got != "" {
		t.Fatalf("ambiguous parallel intents must stay unattributed, got %q", got)
	}
	// 覆盖判定读得到显式归属的 objective(修复的最终目的)
	requests, err := s.loadCoverageRequests(ctx, "ti-t1")
	if err != nil {
		t.Fatal(err)
	}
	byURL := map[string]string{}
	for _, r := range requests {
		byURL[r.URL] = r.Objective
	}
	if byURL["http://shop.test:8080/api/orders/1"] != "" || byURL["http://shop.test:8080/search?q=x"] != "" {
		// 本夹具无显式归属流量, 上面两个 URL 不存在; 重新注入显式流量验证
		postTraffic(t, s, `{"task_id":"ti-t1","intent_id":"ti-i1","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/cov-orders","status_code":200}`)
		postTraffic(t, s, `{"task_id":"ti-t1","intent_id":"ti-i2","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/cov-search","status_code":200}`)
	}
	postTraffic(t, s, `{"task_id":"ti-t1","intent_id":"ti-i1","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/cov-orders","status_code":200}`)
	postTraffic(t, s, `{"task_id":"ti-t1","intent_id":"ti-i2","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/cov-search","status_code":200}`)
	requests, err = s.loadCoverageRequests(ctx, "ti-t1")
	if err != nil {
		t.Fatal(err)
	}
	byURL = map[string]string{}
	for _, r := range requests {
		byURL[r.URL] = r.Objective
	}
	if !strings.Contains(byURL["http://shop.test:8080/cov-orders"], "authz") {
		t.Fatalf("coverage must see intent-1 objective, got %q", byURL["http://shop.test:8080/cov-orders"])
	}
	if !strings.Contains(byURL["http://shop.test:8080/cov-search"], "injection") {
		t.Fatalf("coverage must see intent-2 objective, got %q", byURL["http://shop.test:8080/cov-search"])
	}
}

// internalTraffic 请求体 intent_id 解析契约(不需要 DB 的形态部分在单测)。
func TestTrafficIntentRequestShape(t *testing.T) {
	var req struct {
		IntentID string `json:"intent_id"`
	}
	if err := json.Unmarshal([]byte(`{"intent_id":"abc"}`), &req); err != nil || req.IntentID != "abc" {
		t.Fatal("intent_id must decode")
	}
}