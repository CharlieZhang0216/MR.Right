package server

// noise_pg_test.go —— Noise Governor 控制面契约。
// 任务级三档(relaxed/moderate/strict): 创建校验、缺省 relaxed(现行为零回归)、
// internalScopes 下发给 egress 强制执行、traffic 节流等待诚实入库与展示。

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func noiseCreateTask(t *testing.T, s *Server, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/tasks", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.createTask(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// 缺省与显式 relaxed 都不收紧; 非法档位 400(不静默吞掉用户意图)。
func TestNoiseProfileValidationPostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	for _, body := range []string{
		`{"title":"noise-default","scope":["mr-range"]}`,
		`{"title":"noise-relaxed","scope":["mr-range"],"budget":{"noise":"relaxed"}}`,
	} {
		code, out := noiseCreateTask(t, s, body)
		if code != 200 {
			t.Fatalf("create %s: %d %v", body, code, out)
		}
		id := out["id"].(string)
		get := httptest.NewRequest("GET", "/api/tasks/"+id, nil)
		get.SetPathValue("id", id)
		grec := httptest.NewRecorder()
		s.getTask(grec, get)
		var detail map[string]any
		_ = json.Unmarshal(grec.Body.Bytes(), &detail)
		b, _ := detail["budget"].(map[string]any)
		if b["noise"] != "relaxed" {
			t.Fatalf("default noise must be relaxed (current behavior), got %v", b)
		}
	}
	for _, bad := range []string{"turbo", "off", "strictest"} {
		code, out := noiseCreateTask(t, s,
			`{"title":"noise-bad","scope":["mr-range"],"budget":{"noise":"`+bad+`"}}`)
		if code != 400 {
			t.Fatalf("invalid noise %q must 400, got %d %v", bad, code, out)
		}
	}
	// 显式 moderate/strict 原样落库。
	for _, p := range []string{"moderate", "strict"} {
		code, out := noiseCreateTask(t, s,
			`{"title":"noise-`+p+`","scope":["mr-range"],"budget":{"noise":"`+p+`"}}`)
		if code != 200 {
			t.Fatalf("create %s: %d %v", p, code, out)
		}
		id := out["id"].(string)
		get := httptest.NewRequest("GET", "/api/tasks/"+id, nil)
		get.SetPathValue("id", id)
		grec := httptest.NewRecorder()
		s.getTask(grec, get)
		var detail map[string]any
		_ = json.Unmarshal(grec.Body.Bytes(), &detail)
		b, _ := detail["budget"].(map[string]any)
		if b["noise"] != p {
			t.Fatalf("explicit noise must be preserved, got %v", b)
		}
	}
}

// internalScopes 必须把档位下发给 egress(数据面强制执行的唯一来源)。
func TestNoiseProfileDeliveredViaScopesPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO tasks(id,title,status,scope,budget) VALUES
		('nz-t1','strict task','running','["10.0.0.0/8"]','{"noise":"strict"}'),
		('nz-t2','default task','running','["10.1.0.0/16"]','{}')`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/internal/scopes", nil)
	rec := httptest.NewRecorder()
	s.internalScopes(rec, req)
	if rec.Code != 200 {
		t.Fatalf("scopes http %d", rec.Code)
	}
	var out struct {
		Tasks []struct {
			TaskID string `json:"task_id"`
			Noise  string `json:"noise"`
		} `json:"tasks"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	byID := map[string]string{}
	for _, tk := range out.Tasks {
		byID[tk.TaskID] = tk.Noise
	}
	if byID["nz-t1"] != "strict" {
		t.Fatalf("strict profile must be delivered, got %q", byID["nz-t1"])
	}
	if byID["nz-t2"] != "relaxed" {
		t.Fatalf("missing budget.noise must default to relaxed downstream, got %q", byID["nz-t2"])
	}
}

// 节流等待诚实入库: throttle_wait_ms 落库并在 traffic 列表可见;
// 被排队但最终转发的流量不是 denied(平台约束 ≠ 目标防御, 也 ≠ 拦截)。
func TestNoiseThrottleWaitPersistedPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO tasks(id,title,status,scope) VALUES('nz-t3','synthetic','running','["http://shop.test:8080"]')`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/internal/traffic", strings.NewReader(
		`{"task_id":"nz-t3","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/api/x","status_code":200,"throttle_wait_ms":1500}`))
	rec := httptest.NewRecorder()
	s.internalTraffic(rec, req)
	if rec.Code != 200 {
		t.Fatalf("traffic http %d: %s", rec.Code, rec.Body.String())
	}
	var wait int64
	var denied bool
	if err := s.pool.QueryRow(ctx,
		`SELECT throttle_wait_ms, denied FROM traffic WHERE task_id='nz-t3' ORDER BY id DESC LIMIT 1`).Scan(&wait, &denied); err != nil {
		t.Fatal(err)
	}
	if wait != 1500 || denied {
		t.Fatalf("throttle wait must persist honestly (1500ms, not denied), got %d denied=%v", wait, denied)
	}
	// 列表 API 可见(控制台诚实展示等待)。
	lreq := httptest.NewRequest("GET", "/api/traffic?task_id=nz-t3", nil)
	lrec := httptest.NewRecorder()
	s.listTraffic(lrec, lreq)
	if lrec.Code != 200 {
		t.Fatalf("list http %d", lrec.Code)
	}
	if !strings.Contains(lrec.Body.String(), `"throttle_wait_ms":1500`) {
		t.Fatalf("traffic list must expose throttle_wait_ms: %s", lrec.Body.String())
	}
	// 未携带节流字段的普通流量保持 0(不污染既有口径)。
	req = httptest.NewRequest("POST", "/api/internal/traffic", strings.NewReader(
		`{"task_id":"nz-t3","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/api/y","status_code":200}`))
	rec = httptest.NewRecorder()
	s.internalTraffic(rec, req)
	_ = s.pool.QueryRow(ctx,
		`SELECT throttle_wait_ms FROM traffic WHERE task_id='nz-t3' AND url LIKE '%/api/y'`).Scan(&wait)
	if wait != 0 {
		t.Fatalf("ordinary traffic must keep throttle_wait_ms=0, got %d", wait)
	}
}

// 意图归属必须在列表与详情 API 可见 —— 归属写进库却读不出来,
// 等于审计链断在最后一环(覆盖判定与证据溯源都依赖它)。
func TestTrafficIntentVisibleInAPIsPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO tasks(id,title,status,scope) VALUES('nz-t4','synthetic','running','["http://shop.test:8080"]');
		INSERT INTO intents(id,task_id,round,seq,objective,target,status)
		VALUES('nz-i1','nz-t4',1,1,'probe authz','http://shop.test:8080','running')`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/internal/traffic", strings.NewReader(
		`{"task_id":"nz-t4","intent_id":"nz-i1","host":"shop.test:8080","method":"GET","url":"http://shop.test:8080/api/orders","status_code":200}`))
	rec := httptest.NewRecorder()
	s.internalTraffic(rec, req)
	if rec.Code != 200 {
		t.Fatalf("traffic http %d: %s", rec.Code, rec.Body.String())
	}
	lreq := httptest.NewRequest("GET", "/api/traffic?task_id=nz-t4", nil)
	lrec := httptest.NewRecorder()
	s.listTraffic(lrec, lreq)
	if !strings.Contains(lrec.Body.String(), `"intent_id":"nz-i1"`) {
		t.Fatalf("traffic list must expose intent attribution: %s", lrec.Body.String())
	}
	var id int64
	_ = s.pool.QueryRow(ctx, `SELECT id FROM traffic WHERE task_id='nz-t4' ORDER BY id DESC LIMIT 1`).Scan(&id)
	dreq := httptest.NewRequest("GET", "/api/traffic/"+strconv.FormatInt(id, 10), nil)
	dreq.SetPathValue("id", strconv.FormatInt(id, 10))
	drec := httptest.NewRecorder()
	s.trafficDetail(drec, dreq)
	if drec.Code != 200 || !strings.Contains(drec.Body.String(), `"intent_id":"nz-i1"`) {
		t.Fatalf("traffic detail must expose intent attribution: %d %s", drec.Code, drec.Body.String())
	}
}
