package server

// llm_format_pg_test.go —— profile.format 接线契约 (#197 Anthropic 原生协议)。
// 协议本身在 core/llm 已锁死; 这里锁控制面接线最容易悄悄失效的四条:
//  1. format 落库、进池、随 API 返回(与 reasoning_effort 同范式);
//  2. 非法 format 必须 400(静默透传会让请求打到错误端点);
//  3. PATCH 不带 format 不得清掉已存值(不误伤);
//  4. format 变化必须触发池重建(指纹含 format), 否则旧协议继续生效。

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/charliezhang0216/mr.right/core/llm"
)

// FM-01: format 往返 —— 落库/进池/API 返回。
func TestLLMProfileFormatRoundTripPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	code, out := addProfile(t, s, `{"name":"claude","base_url":"http://a.test","api_key":"k","model":"claude-test","format":"anthropic"}`)
	if code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	var format string
	if err := s.pool.QueryRow(ctx, `SELECT format FROM llm_profiles WHERE id=$1`, id).Scan(&format); err != nil || format != "anthropic" {
		t.Fatalf("format must persist, got %q err=%v", format, err)
	}
	ps := s.loadLLMProfiles(ctx)
	if len(ps) != 1 || ps[0].Format != "anthropic" {
		t.Fatalf("loaded profile must carry format, got %#v", ps)
	}
	req := httptest.NewRequest("GET", "/api/llm/profiles", nil)
	rec := httptest.NewRecorder()
	s.listLLMProfiles(rec, req)
	var list struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Items) != 1 || list.Items[0]["format"] != "anthropic" {
		t.Fatalf("list must expose format, got %#v", list.Items)
	}
}

// FM-02: 非法 format 拒绝(create 与 update 都是 400)。
func TestLLMProfileFormatValidationPostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	if code, _ := addProfile(t, s, `{"name":"x","base_url":"http://a.test","api_key":"k","model":"m","format":"gemini"}`); code != 400 {
		t.Errorf("invalid format on create must be 400, got %d", code)
	}
	_, out := addProfile(t, s, `{"name":"x","base_url":"http://a.test","api_key":"k","model":"m"}`)
	id, _ := out["id"].(string)
	req := httptest.NewRequest("PATCH", "/api/llm/profiles/"+id, strings.NewReader(`{"format":"cohere"}`))
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.updateLLMProfile(rec, req)
	if rec.Code != 400 {
		t.Errorf("invalid format on update must be 400, got %d", rec.Code)
	}
}

// FM-03: PATCH 只改名字不得清掉 format; 显式空串 = 回到 openai 缺省。
func TestLLMProfileFormatPreservedOnPartialUpdatePostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	_, out := addProfile(t, s, `{"name":"a","base_url":"http://a.test","api_key":"k","model":"m","format":"anthropic"}`)
	id, _ := out["id"].(string)
	req := httptest.NewRequest("PATCH", "/api/llm/profiles/"+id, strings.NewReader(`{"name":"renamed"}`))
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.updateLLMProfile(rec, req)
	if rec.Code != 200 {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body.String())
	}
	var format string
	_ = s.pool.QueryRow(ctx, `SELECT format FROM llm_profiles WHERE id=$1`, id).Scan(&format)
	if format != "anthropic" {
		t.Errorf("PATCH without format must keep the stored value, got %q", format)
	}
	req2 := httptest.NewRequest("PATCH", "/api/llm/profiles/"+id, strings.NewReader(`{"format":""}`))
	req2.SetPathValue("id", id)
	rec2 := httptest.NewRecorder()
	s.updateLLMProfile(rec2, req2)
	_ = s.pool.QueryRow(ctx, `SELECT format FROM llm_profiles WHERE id=$1`, id).Scan(&format)
	if rec2.Code != 200 || format != "" {
		t.Errorf("explicit empty format must clear, code=%d got %q", rec2.Code, format)
	}
}

// FM-04: 指纹含 format —— 协议变化必须重建池。
func TestLLMPoolFingerprintIncludesFormat(t *testing.T) {
	a := llm.Profile{ID: "p", Name: "p", BaseURL: "http://a", APIKey: "k", Model: "m"}
	b := a
	b.Format = "anthropic"
	if profilesFingerprint([]llm.Profile{a}) == profilesFingerprint([]llm.Profile{b}) {
		t.Error("format change must invalidate the pool cache, otherwise the old protocol keeps serving")
	}
}

// FM-05: 缺省 format 的旧 profile 零回归 —— 空串进池走 openai。
func TestLLMProfileLegacyDefaultFormatPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	_, out := addProfile(t, s, `{"name":"legacy","base_url":"http://a.test/v1","api_key":"k","model":"m"}`)
	id, _ := out["id"].(string)
	var format string
	_ = s.pool.QueryRow(ctx, `SELECT format FROM llm_profiles WHERE id=$1`, id).Scan(&format)
	if format != "" {
		t.Errorf("legacy profile must default to empty format, got %q", format)
	}
	ps := s.loadLLMProfiles(ctx)
	if len(ps) != 1 || ps[0].Format != "" {
		t.Fatalf("legacy load must keep empty format, got %#v", ps)
	}
}