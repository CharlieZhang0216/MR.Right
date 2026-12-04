package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ★ POST /api/tasks/polish 的 handler 契约(隔离 PG + fake provider)。
//
// 锁死四条最容易悄悄失效的接线:
//  1. LLM 草案经硬校验后回传(越界 scope 丢弃留痕、预算钳制), 原始输出不外泄;
//  2. 未配置 LLM / LLM 全灭时诚实降级(polished=false + 原因), 不编造草案;
//  3. polish 是只读建议: 不建任务、不启动 planner、不代答授权开关;
//  4. 用量按真实服务模型记账(role=polish), 成本可归因。

func polishProvider(t *testing.T, content string, usage string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"choices":[{"message":{"content":%s}}],"usage":%s,"model":"m-polish"}`,
			mustJSONString(t, content), usage)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func postPolish(t *testing.T, s *Server, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/tasks/polish", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.polishTask(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// 正常路径: LLM 草案里混入非法 scope 与超界预算 → 回传必须已清洗,
// 且带 dropped 明细供前端展示; 不得回传 acknowledged/preauth 等授权开关。
func TestPolishHandlerSanitizesLLMDraftPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	draft := `{"title":"深度灰盒业务安全验证","goal":"以灰盒方式深度验证业务逻辑与授权缺陷","scope":["mr-range","has space","https://shop.example.com:8443/admin"],"budget":{"max_rounds":999,"workers":50,"max_turns":14,"extend_rounds":2},"notes":"建议补充店长账号"}`
	prov := polishProvider(t, "```json\n"+draft+"\n```", `{"prompt_tokens":120,"completion_tokens":80}`)
	addProfile(t, s, fmt.Sprintf(`{"name":"p","base_url":%q,"api_key":"k","model":"m-polish","priority":1}`, prov.URL))

	code, out := postPolish(t, s, `{"intent":"深度 web 渗透测试，灰盒，尽可能挖掘业务安全","scope_hint":["mr-range"]}`)
	if code != 200 {
		t.Fatalf("polish must succeed, got %d %v", code, out)
	}
	if out["polished"] != true {
		t.Errorf("polished flag must be true on LLM success: %v", out)
	}
	d, _ := out["draft"].(map[string]any)
	if d == nil {
		t.Fatalf("draft missing: %v", out)
	}
	sc, _ := d["scope"].([]any)
	if len(sc) != 2 || sc[0] != "mr-range" || sc[1] != "shop.example.com:8443" {
		t.Errorf("scope must be sanitized(valid + URL host), got %v", sc)
	}
	dropped, _ := d["dropped"].([]any)
	if len(dropped) == 0 {
		t.Error("dropped entries must be surfaced, not silent")
	}
	b, _ := d["budget"].(map[string]any)
	if b == nil || b["max_rounds"] != float64(20) || b["workers"] != float64(5) {
		t.Errorf("budget must clamp to form bounds, got %v", b)
	}
	raw, _ := json.Marshal(out)
	for _, forbidden := range []string{`"acknowledged"`, `"preauth_writes"`, `"authorization"`} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Errorf("polish must never decide authorization switches, found %s", forbidden)
		}
	}
	// 只读建议: 不得建任务。
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM tasks`).Scan(&n)
	if n != 0 {
		t.Errorf("polish must not create tasks, found %d", n)
	}
	// 用量记账: role=polish, 按真实服务模型。
	var role, model string
	var pt, ct int
	if err := s.pool.QueryRow(ctx, `SELECT role, model, prompt_tokens, completion_tokens FROM llm_usage ORDER BY id DESC LIMIT 1`).Scan(&role, &model, &pt, &ct); err != nil {
		t.Fatalf("usage must be recorded: %v", err)
	}
	if role != "polish" || model != "m-polish" || pt != 120 || ct != 80 {
		t.Errorf("usage attribution wrong: role=%s model=%s %d/%d", role, model, pt, ct)
	}
}

// 未配置 LLM: 诚实降级 —— polished=false + 原因, 回传用户输入原样骨架,
// 不编造 title/goal/scope(用户约束: 不放宽断言, 不伪造能力)。
func TestPolishHandlerDegradesWithoutLLMPostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	code, out := postPolish(t, s, `{"intent":"灰盒业务安全测试","scope_hint":["mr-range"]}`)
	if code != 200 {
		t.Fatalf("degradation must be a 200 honest fallback, got %d %v", code, out)
	}
	if out["polished"] != false {
		t.Errorf("must report polished=false when LLM unavailable: %v", out)
	}
	if reason, _ := out["reason"].(string); reason == "" {
		t.Error("degradation reason must be explicit")
	}
	d, _ := out["draft"].(map[string]any)
	if d == nil {
		t.Fatalf("fallback draft missing: %v", out)
	}
	sc, _ := d["scope"].([]any)
	if len(sc) != 1 || sc[0] != "mr-range" {
		t.Errorf("fallback must echo the user's scope hint verbatim, got %v", sc)
	}
	if g, _ := d["goal"].(string); g != "灰盒业务安全测试" {
		t.Errorf("fallback goal must be the user intent, not invented text, got %q", g)
	}
}

// LLM 全灭(传输层失败): 同样诚实降级, 不把错误当草案。
func TestPolishHandlerDegradesOnLLMFailurePostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		fmt.Fprint(w, `{"error":{"message":"boom"}}`)
	}))
	defer bad.Close()
	addProfile(t, s, fmt.Sprintf(`{"name":"bad","base_url":%q,"api_key":"k","model":"m-bad","priority":1}`, bad.URL))
	code, out := postPolish(t, s, `{"intent":"深度渗透","scope_hint":["mr-range"]}`)
	if code != 200 || out["polished"] != false {
		t.Fatalf("LLM failure must degrade honestly, got %d %v", code, out)
	}
	if reason, _ := out["reason"].(string); reason == "" {
		t.Error("failure reason must be explicit")
	}
}

// LLM 回了 200 但内容不是 JSON: 不得把废话当草案, 走降级。
func TestPolishHandlerDegradesOnGarbageOutputPostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	prov := polishProvider(t, "I cannot help with that.", `{}`)
	addProfile(t, s, fmt.Sprintf(`{"name":"p","base_url":%q,"api_key":"k","model":"m-polish","priority":1}`, prov.URL))
	code, out := postPolish(t, s, `{"intent":"深度渗透","scope_hint":["mr-range"]}`)
	if code != 200 || out["polished"] != false {
		t.Fatalf("garbage output must degrade, got %d %v", code, out)
	}
}

// 入参校验: 空意图 400; 坏 JSON 400。润色不是无门槛的 LLM 代理。
func TestPolishHandlerRejectsBadInputPostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	for _, body := range []string{`{"intent":"  "}`, `{"intent":""}`, `{`, `{"scope_hint":["mr-range"]}`} {
		code, _ := postPolish(t, s, body)
		if code != 400 {
			t.Errorf("body %q must be rejected with 400, got %d", body, code)
		}
	}
}

// 路由必须注册且走 JWT 鉴权 —— 未带 token 一律 401, 不得匿名调用烧 LLM。
func TestPolishRouteRequiresAuthPostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	s.jwtKey = bytes.Repeat([]byte("k"), 32)
	h := s.Routes()
	req := httptest.NewRequest("POST", "/api/tasks/polish", strings.NewReader(`{"intent":"x"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("anonymous polish must be 401, got %d (route missing?)", rec.Code)
	}
	tok, err := s.signJWT("admin")
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest("POST", "/api/tasks/polish", strings.NewReader(`{"intent":"深度渗透","scope_hint":["mr-range"]}`))
	req2.Header.Set("Authorization", "Bearer "+tok)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("authenticated polish must reach handler, got %d %s", rec2.Code, rec2.Body.String())
	}
}

// 单 provider 回落路径同样可润色(老部署零改动) —— 与 llmPool 回落语义一致。
func TestPolishFallsBackToLegacySettingsPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	prov := polishProvider(t, `{"title":"T","goal":"G","scope":["mr-range"],"budget":{}}`, `{}`)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO settings(key,value) VALUES('llm.api_key','k'),('llm.base_url',$1),('llm.model','legacy-m')
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, prov.URL); err != nil {
		t.Fatal(err)
	}
	invalidateLLMPool()
	code, out := postPolish(t, s, `{"intent":"深度渗透","scope_hint":["mr-range"]}`)
	if code != 200 || out["polished"] != true {
		t.Fatalf("legacy single-provider polish must work, got %d %v", code, out)
	}
}

