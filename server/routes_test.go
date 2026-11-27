package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// ★ 路由注册门禁。
//
// 为什么需要: 业务 handler 的测试都是直调 s.someHandler(rec, req), **不经过 mux**。
// 于是两类致命缺陷可以一路绿灯溜到线上:
//  1. 忘记注册路由 —— handler 写好了、测试全绿, 但前端调用永远 404;
//  2. 同一 pattern 注册两次 —— http.ServeMux 在注册时直接 panic, 服务启动即挂。
//
// 这两条都必须在零依赖(无 PG)的门禁里锁死。
func TestRoutesRegisterWithoutConflict(t *testing.T) {
	s := &Server{}
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("Routes() panicked — duplicate or malformed pattern registration: %v", p)
		}
	}()
	if s.Routes() == nil {
		t.Fatal("Routes() returned nil")
	}
}

// 新增的业务端点必须真的挂在 mux 上, 且鉴权在路由层生效。
// 用"未带凭据 → 401"反证路由存在: 若漏注册, 落到静态兜底会返回 200/404 而非 401。
func TestEvidenceAndRetestRoutesAreWired(t *testing.T) {
	s := &Server{}
	h := s.Routes()
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/findings/f-1/evidence"},
		{"DELETE", "/api/findings/f-1/evidence/101"},
		{"POST", "/api/findings/f-1/retest"},
		{"GET", "/api/traffic/101"},
		{"GET", "/api/llm/profiles"},
		{"POST", "/api/llm/profiles"},
		{"PATCH", "/api/llm/profiles/p1"},
		{"DELETE", "/api/llm/profiles/p1"},
		{"GET", "/api/llm/health"},
		{"GET", "/api/notify/channels"},
		{"POST", "/api/notify/channels"},
		{"PATCH", "/api/notify/channels/c1"},
		{"DELETE", "/api/notify/channels/c1"},
		{"POST", "/api/notify/channels/c1/test"},
		{"GET", "/api/notify/deliveries"},
		{"POST", "/api/notify/deliveries/1/retry"},
		{"GET", "/api/tasks/t-1/graph"},
	} {
		req := httptest.NewRequest(c.method, c.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s must be routed and auth-guarded (want 401), got %d — "+
				"a missing registration falls through to the static handler", c.method, c.path, rec.Code)
		}
	}
}
