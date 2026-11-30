package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/charliezhang0216/mr.right/core/llm"
)

// ★ P2-6: 多模型池的控制面契约。
//
// 池本身的行为在 core/llm 已锁死; 这里锁的是**接线**上最容易悄悄失效的四条:
//  1. 池必须缓存 —— 每次调用重建会把熔断状态清零, 熔断形同虚设;
//  2. 掩码回传不得擦掉真实密钥 —— 否则"只改个名字"就把 profile 改废;
//  3. 密钥不得从任何 API 出口泄露;
//  4. 没配 profile 时回落既有单 provider 设置(老部署零改动可用)。
func llmPoolFixture(t *testing.T) (*Server, context.Context) {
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
	invalidateLLMPool()
	t.Cleanup(invalidateLLMPool)
	return &Server{pool: db, sseHub: NewSSEHub()}, ctx
}

func addProfile(t *testing.T, s *Server, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/llm/profiles", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.createLLMProfile(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// 链序即优先级: priority 小者先试, 不做随机负载均衡。
func TestLLMProfilesAreOrderedByPriority(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	for _, b := range []string{
		`{"name":"backup","base_url":"http://b.test/v1","api_key":"k-b","model":"m-b","priority":50}`,
		`{"name":"primary","base_url":"http://a.test/v1","api_key":"k-a","model":"m-a","priority":10}`,
		`{"name":"off","base_url":"http://c.test/v1","api_key":"k-c","model":"m-c","priority":1,"enabled":false}`,
	} {
		if code, out := addProfile(t, s, b); code != 200 {
			t.Fatalf("create failed: %d %v", code, out)
		}
	}
	ps := s.loadLLMProfiles(ctx)
	if len(ps) != 2 {
		t.Fatalf("disabled profiles must be excluded from the chain, got %d", len(ps))
	}
	if ps[0].Name != "primary" || ps[1].Name != "backup" {
		t.Errorf("chain must follow priority, got %s then %s", ps[0].Name, ps[1].Name)
	}
	pool, err := s.llmPool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	models := pool.Models()
	if len(models) != 2 || models[0] != "m-a" {
		t.Errorf("pool must preserve chain order, got %v", models)
	}
}

// ★ 池必须缓存: 同一配置下反复取池, 熔断状态不得被清零。
func TestLLMPoolIsCachedSoBreakerStateSurvives(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	var hits int
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":{"message":"invalid api key"}}`)
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"content":"ok"}}],"usage":{},"model":"m-b"}`)
	}))
	defer good.Close()
	addProfile(t, s, fmt.Sprintf(`{"name":"bad","base_url":%q,"api_key":"k","model":"m-a","priority":1}`, bad.URL))
	addProfile(t, s, fmt.Sprintf(`{"name":"good","base_url":%q,"api_key":"k","model":"m-b","priority":2}`, good.URL))

	for i := 0; i < 3; i++ {
		p, err := s.llmPool(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Complete(ctx, "", []llm.Message{{Role: "user", Content: "hi"}}, 50); err != nil {
			t.Fatalf("call %d must fail over: %v", i, err)
		}
	}
	if hits != 1 {
		t.Errorf("breaker state was reset between calls — bad profile hit %d times, want 1", hits)
	}
}

// 配置变更必须重建池(否则改了密钥还在用旧的)。
func TestLLMPoolRebuildsWhenConfigChanges(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	_, out := addProfile(t, s, `{"name":"a","base_url":"http://a.test/v1","api_key":"k1","model":"m1"}`)
	id, _ := out["id"].(string)
	p1, err := s.llmPool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("PATCH", "/api/llm/profiles/"+id, strings.NewReader(`{"model":"m2"}`))
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.updateLLMProfile(rec, req)
	if rec.Code != 200 {
		t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
	}
	p2, err := s.llmPool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 {
		t.Error("config change must invalidate the cached pool")
	}
	if p2.Models()[0] != "m2" {
		t.Errorf("rebuilt pool must use the new model, got %v", p2.Models())
	}
}

// ★ 掩码回传不得擦掉真实密钥。
func TestLLMProfileUpdateKeepsKeyOnMaskedEcho(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	_, out := addProfile(t, s, `{"name":"a","base_url":"http://a.test/v1","api_key":"sk-real-secret-123456","model":"m1"}`)
	id, _ := out["id"].(string)
	for _, echo := range []string{`{"name":"renamed","api_key":"sk-r****3456"}`, `{"api_key":"****"}`, `{"api_key":""}`} {
		req := httptest.NewRequest("PATCH", "/api/llm/profiles/"+id, strings.NewReader(echo))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		s.updateLLMProfile(rec, req)
		if rec.Code != 200 {
			t.Fatalf("update %s: %d", echo, rec.Code)
		}
		var key string
		if err := s.pool.QueryRow(ctx, `SELECT api_key FROM llm_profiles WHERE id=$1`, id).Scan(&key); err != nil {
			t.Fatal(err)
		}
		if key != "sk-real-secret-123456" {
			t.Fatalf("masked echo %s wiped the real key: %q", echo, key)
		}
	}
	// 真密钥回传则必须更新。
	req := httptest.NewRequest("PATCH", "/api/llm/profiles/"+id, strings.NewReader(`{"api_key":"sk-brand-new-999"}`))
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.updateLLMProfile(rec, req)
	var key string
	_ = s.pool.QueryRow(ctx, `SELECT api_key FROM llm_profiles WHERE id=$1`, id).Scan(&key)
	if key != "sk-brand-new-999" {
		t.Errorf("a genuine new key must be persisted, got %q", key)
	}
}

// 任何 API 出口都不得泄露明文密钥。
func TestLLMProfileAPIsNeverLeakKeys(t *testing.T) {
	s, _ := llmPoolFixture(t)
	addProfile(t, s, `{"name":"a","base_url":"http://a.test/v1","api_key":"sk-ultra-secret-abcdef","model":"m1"}`)
	req := httptest.NewRequest("GET", "/api/llm/profiles", nil)
	rec := httptest.NewRecorder()
	s.listLLMProfiles(rec, req)
	if rec.Code != 200 {
		t.Fatalf("list: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "ultra-secret") {
		t.Error("list endpoint leaked the API key")
	}
	var out struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Items) != 1 || !strings.Contains(out.Items[0]["api_key"].(string), "****") {
		t.Errorf("key must be masked, got %#v", out.Items)
	}
	// 健康接口同样不得泄露。
	hreq := httptest.NewRequest("GET", "/api/llm/health", nil)
	hrec := httptest.NewRecorder()
	s.llmPoolHealth(hrec, hreq)
	if strings.Contains(hrec.Body.String(), "ultra-secret") {
		t.Error("health endpoint leaked the API key")
	}
}

// 输入校验与删除。
func TestLLMProfileCRUDValidation(t *testing.T) {
	s, _ := llmPoolFixture(t)
	for _, b := range []string{
		`{"name":"x","model":"m"}`,
		`{"name":"x","base_url":"http://a.test/v1"}`,
		`{"name":"x","base_url":"http://a.test/v1","model":"m"}`,
		`{"name":"x","base_url":"http://a.test/v1","model":"m","api_key":"****"}`,
		`not json`,
	} {
		if code, _ := addProfile(t, s, b); code == 200 {
			t.Errorf("invalid create must be rejected: %s", b)
		}
	}
	req := httptest.NewRequest("PATCH", "/api/llm/profiles/nope", strings.NewReader(`{"model":"m"}`))
	req.SetPathValue("id", "nope")
	rec := httptest.NewRecorder()
	s.updateLLMProfile(rec, req)
	if rec.Code != 404 {
		t.Errorf("missing profile update must be 404, got %d", rec.Code)
	}
	dreq := httptest.NewRequest("DELETE", "/api/llm/profiles/nope", nil)
	dreq.SetPathValue("id", "nope")
	drec := httptest.NewRecorder()
	s.deleteLLMProfile(drec, dreq)
	if drec.Code != 404 {
		t.Errorf("missing profile delete must be 404, got %d", drec.Code)
	}
	_, out := addProfile(t, s, `{"name":"a","base_url":"http://a.test/v1","api_key":"k","model":"m"}`)
	id, _ := out["id"].(string)
	dreq2 := httptest.NewRequest("DELETE", "/api/llm/profiles/"+id, nil)
	dreq2.SetPathValue("id", id)
	drec2 := httptest.NewRecorder()
	s.deleteLLMProfile(drec2, dreq2)
	if drec2.Code != 200 {
		t.Errorf("delete failed: %d", drec2.Code)
	}
}

// 没配 profile 时回落既有单 provider 设置 —— 老部署零改动可用。
func TestLLMPoolFallsBackToLegacySettings(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	if _, err := s.llmPool(ctx); err == nil {
		t.Fatal("unconfigured pool must error, not silently succeed")
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO settings(key,value) VALUES('llm.api_key','k'),('llm.base_url','http://legacy.test/v1'),('llm.model','legacy-m')
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`); err != nil {
		t.Fatal(err)
	}
	invalidateLLMPool()
	p, err := s.llmPool(ctx)
	if err != nil {
		t.Fatalf("legacy settings must still work: %v", err)
	}
	if got := p.Models(); len(got) != 1 || got[0] != "legacy-m" {
		t.Errorf("fallback must use the legacy model, got %v", got)
	}
}

// 迁移可重复执行且不丢配置。
func TestLLMProfileMigrationIsIdempotent(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	addProfile(t, s, `{"name":"a","base_url":"http://a.test/v1","api_key":"k","model":"m"}`)
	for i := 0; i < 2; i++ {
		if _, err := s.pool.Exec(ctx, schemaSQL); err != nil {
			t.Fatalf("re-applying schema #%d: %v", i, err)
		}
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM llm_profiles`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("migration must not drop profiles, got %d", n)
	}
}

// ★ 2026-11-30 推理档位接线契约(长思考模型预算修复):
//  1. profile 的 reasoning_effort 必须落库、进池、随 API 返回;
//  2. 非法档位必须 400(静默透传会让 provider 400 且用户无从知道写错);
//  3. PATCH 不带该字段不得清掉已存档位(与掩码密钥同一条「不误伤」原则);
//  4. 档位变化必须触发池重建(指纹含档位), 否则旧档继续生效;
//  5. 单模型回落路径读 llm.reasoning_effort 设置。
func TestLLMProfileReasoningEffortRoundTrip(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	code, out := addProfile(t, s, `{"name":"pro","base_url":"http://a.test/v1","api_key":"k","model":"deepseek-v4-pro","reasoning_effort":"low"}`)
	if code != 200 {
		t.Fatalf("create with effort=low: %d", code)
	}
	id, _ := out["id"].(string)
	var effort string
	if err := s.pool.QueryRow(ctx, `SELECT reasoning_effort FROM llm_profiles WHERE id=$1`, id).Scan(&effort); err != nil || effort != "low" {
		t.Fatalf("effort must persist, got %q err=%v", effort, err)
	}
	// 进池: 池内 profile 携带档位。
	ps := s.loadLLMProfiles(ctx)
	if len(ps) != 1 || ps[0].ReasoningEffort != "low" {
		t.Fatalf("loaded profile must carry effort, got %#v", ps)
	}
	// API 返回档位。
	req := httptest.NewRequest("GET", "/api/llm/profiles", nil)
	rec := httptest.NewRecorder()
	s.listLLMProfiles(rec, req)
	var list struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Items) != 1 || list.Items[0]["reasoning_effort"] != "low" {
		t.Fatalf("list must expose effort, got %#v", list.Items)
	}
	// PATCH 只改名字: 档位不得被清掉。
	preq := httptest.NewRequest("PATCH", "/api/llm/profiles/"+id, strings.NewReader(`{"name":"renamed"}`))
	preq.SetPathValue("id", id)
	prec := httptest.NewRecorder()
	s.updateLLMProfile(prec, preq)
	if prec.Code != 200 {
		t.Fatalf("rename: %d", prec.Code)
	}
	_ = s.pool.QueryRow(ctx, `SELECT reasoning_effort FROM llm_profiles WHERE id=$1`, id).Scan(&effort)
	if effort != "low" {
		t.Errorf("PATCH without effort must keep the stored value, got %q", effort)
	}
	// 显式空串 = 清除(用 provider 默认)。
	preq2 := httptest.NewRequest("PATCH", "/api/llm/profiles/"+id, strings.NewReader(`{"reasoning_effort":""}`))
	preq2.SetPathValue("id", id)
	prec2 := httptest.NewRecorder()
	s.updateLLMProfile(prec2, preq2)
	_ = s.pool.QueryRow(ctx, `SELECT reasoning_effort FROM llm_profiles WHERE id=$1`, id).Scan(&effort)
	if prec2.Code != 200 || effort != "" {
		t.Errorf("explicit empty effort must clear, code=%d got %q", prec2.Code, effort)
	}
}

func TestLLMProfileReasoningEffortValidation(t *testing.T) {
	s, _ := llmPoolFixture(t)
	if code, _ := addProfile(t, s, `{"name":"x","base_url":"http://a.test/v1","api_key":"k","model":"m","reasoning_effort":"turbo"}`); code != 400 {
		t.Errorf("invalid effort on create must be 400, got %d", code)
	}
	_, out := addProfile(t, s, `{"name":"x","base_url":"http://a.test/v1","api_key":"k","model":"m"}`)
	id, _ := out["id"].(string)
	req := httptest.NewRequest("PATCH", "/api/llm/profiles/"+id, strings.NewReader(`{"reasoning_effort":"ultra"}`))
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.updateLLMProfile(rec, req)
	if rec.Code != 400 {
		t.Errorf("invalid effort on update must be 400, got %d", rec.Code)
	}
}

func TestLLMPoolFingerprintIncludesReasoningEffort(t *testing.T) {
	a := llm.Profile{ID: "p", Name: "p", BaseURL: "http://a/v1", APIKey: "k", Model: "m"}
	b := a
	b.ReasoningEffort = "low"
	if profilesFingerprint([]llm.Profile{a}) == profilesFingerprint([]llm.Profile{b}) {
		t.Error("effort change must invalidate the pool cache, otherwise the old effort keeps serving")
	}
}

func TestLLMFallbackCarriesReasoningEffortSetting(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO settings(key,value) VALUES('llm.api_key','k'),('llm.base_url','http://legacy.test/v1'),('llm.model','legacy-m'),('llm.reasoning_effort','low')
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`); err != nil {
		t.Fatal(err)
	}
	invalidateLLMPool()
	ps := s.loadLLMProfiles(ctx)
	if len(ps) != 0 {
		t.Fatal("fixture must have no profiles for the fallback path")
	}
	p, err := s.llmPool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// 池行为验证: 假 provider 断言收到 reasoning_effort=low。
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ReasoningEffort string `json:"reasoning_effort"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = body.ReasoningEffort
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1},"model":"m"}`)
	}))
	defer srv.Close()
	if _, err := s.pool.Exec(ctx, `UPDATE settings SET value=$1 WHERE key='llm.base_url'`, srv.URL); err != nil {
		t.Fatal(err)
	}
	invalidateLLMPool()
	p, err = s.llmPool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Complete(ctx, "", []llm.Message{{Role: "user", Content: "hi"}}, 50); err != nil {
		t.Fatal(err)
	}
	if got != "low" {
		t.Errorf("fallback path must send the configured effort, got %q", got)
	}
}

// internalLLM 默认输出预算: 长思考模型 reasoning 占额度, 1200 会把 content
// 吃空(2026-11-30 v4-pro 实测)。默认值必须 ≥4000, 且显式传值优先。
func TestInternalLLMDefaultBudgetFitsReasoningModels(t *testing.T) {
	s, _ := llmPoolFixture(t)
	var gotMax int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MaxTokens int `json:"max_tokens"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotMax = body.MaxTokens
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1},"model":"m"}`)
	}))
	defer srv.Close()
	addProfile(t, s, fmt.Sprintf(`{"name":"m","base_url":%q,"api_key":"k","model":"m"}`, srv.URL))
	req := httptest.NewRequest("POST", "/api/internal/llm", strings.NewReader(`{"task_id":"t1","role":"worker","messages":[{"role":"user","content":"hi"}]}`))
	rec := httptest.NewRecorder()
	s.internalLLM(rec, req)
	if rec.Code != 200 {
		t.Fatalf("internal llm: %d %s", rec.Code, rec.Body.String())
	}
	if gotMax < 4000 {
		t.Errorf("default max_tokens must fit reasoning models (>=4000), got %d", gotMax)
	}
	// 显式传值优先。
	req2 := httptest.NewRequest("POST", "/api/internal/llm", strings.NewReader(`{"task_id":"t1","role":"worker","messages":[{"role":"user","content":"hi"}],"max_tokens":9000}`))
	rec2 := httptest.NewRecorder()
	s.internalLLM(rec2, req2)
	if gotMax != 9000 {
		t.Errorf("explicit max_tokens must win, got %d", gotMax)
	}
}
